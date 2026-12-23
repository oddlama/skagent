{
  description = "skagent: FIDO2 ssh-agent with resident keys, derived post-quantum SSH keys and an age plugin";

  inputs = {
    # RustSec's advisories for `checks.advisories`; `nix flake update
    # advisory-db` brings the newest.
    advisory-db = {
      url = "github:rustsec/advisory-db";
      flake = false;
    };
    devshell = {
      url = "github:numtide/devshell";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    flake-parts.url = "github:hercules-ci/flake-parts";
    # The home-manager module's VM test, and the typed `homeModules` output.
    home-manager = {
      url = "github:nix-community/home-manager";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    nci = {
      url = "github:90-008/nix-cargo-integration";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    treefmt-nix = {
      url = "github:numtide/treefmt-nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    inputs:
    inputs.flake-parts.lib.mkFlake { inherit inputs; } {
      imports = [
        inputs.devshell.flakeModule
        inputs.home-manager.flakeModules.home-manager
        inputs.nci.flakeModule
        inputs.treefmt-nix.flakeModule
      ];

      # The packages default to this flake's builds for the host platform.
      flake.homeModules.default =
        { lib, pkgs, ... }:
        let
          packages = inputs.self.packages.${pkgs.stdenv.hostPlatform.system};
        in
        {
          imports = [ ./nix/home-manager.nix ];
          services.skagent = {
            package = lib.mkDefault packages.default;
            popup.package = lib.mkDefault packages.pinentry;
          };
        };

      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];

      perSystem =
        {
          config,
          lib,
          pkgs,
          ...
        }:
        let
          # The project is named apart from its crates: nci exposes both under
          # `nci.outputs`, and a project called `skagent` would collide with the
          # `skagent` crate.
          projectName = "workspace";
          crateOutputs = lib.filterAttrs (name: _: name != projectName) config.nci.outputs;

          # skagent opens `/dev/hidraw*` devices only and finds them in sysfs
          # itself: libfido2's PC/SC transport would only pull pcsclite into
          # the closure (and the standalone plugin's initrds).
          #
          # Two things were read in libfido2's sources of one release:
          # `CancelSlot::cancel` (skagent-fido/src/raw.rs) argues that
          # fido_dev_cancel may run next to another call on the same handle,
          # from what each writes; `hidraw.rs` repeats its device filter. A
          # nixpkgs update to another release stops here until both are read
          # again in its sources and this says that release.
          libfido2 =
            let
              built = pkgs.libfido2.override { withPcsclite = false; };
              readFor = "1.17";
            in
            assert lib.assertMsg (lib.versions.majorMinor built.version == readFor) ''
              libfido2 ${built.version} isn't the release skagent was argued for (${readFor}):
              re-read what fido_dev_cancel and the calls it runs next to touch (CancelSlot::cancel
              in crates/skagent-fido/src/raw.rs) and fido_hid_manifest's filter (hidraw.rs) in its
              sources, then change `readFor` in flake.nix.
            '';
            built;

          # What the -sys crates link: libfido2 for security keys, tpm2-tss
          # for the TPM (per-host derived SSH keys).
          systemLibraries = {
            nativeBuildInputs = [
              pkgs.pkg-config
              pkgs.rustPlatform.bindgenHook
            ];
            buildInputs = [
              libfido2
              pkgs.openssl
              pkgs.tpm2-tss
              pkgs.zlib
            ];
          };
          inherit (pkgs.llvmPackages) libclang;

          # What cargo builds from, and nothing else: a change to the docs,
          # the VM tests or the popup doesn't rebuild and retest every crate
          # (and with them every VM test). The crates read no file outside
          # their own directories. The project's path stays the whole
          # repository: nci and dream2nix read Cargo.lock from it while
          # evaluating, which a fileset's path can't be read for then (`nix
          # flake check --no-build`). crane's `src` is dream2nix's mkForce of
          # that path; this has to beat it, there. nci's drvConfig
          # (attrsOf anything) takes one layer of priority itself, so the
          # override is wrapped twice: the inner one reaches dream2nix.
          cargoSourceForCrane = lib.mkOverride 40 (lib.mkOverride 40 cargoSource);
          cargoSource = lib.fileset.toSource {
            root = ./.;
            fileset = lib.fileset.unions [
              ./Cargo.lock
              ./Cargo.toml
              ./clippy.toml
              ./crates
            ];
          };

          # `command` on the crates' sources with `toolchain`, outside of
          # nci: for checks that need another toolchain or another cargo
          # command. The toolchain and crane come from what nci pins.
          cargoCommand =
            {
              name,
              toolchain,
              command,
            }:
            let
              craneLib = (import inputs.nci.inputs.crane { inherit pkgs; }).overrideToolchain (_: toolchain);
            in
            craneLib.mkCargoDerivation (
              systemLibraries
              // {
                pname = "skagent-${name}";
                version = "0.1.0";
                src = cargoSource;
                cargoArtifacts = null;
                cargoVendorDir = craneLib.vendorCargoDeps { cargoLock = ./Cargo.lock; };
                buildPhaseCargoCommand = command;
                installPhaseCommand = "touch $out";
                doInstallCargoArtifacts = false;
              }
            );

          # skagent-pinentry (GPUI): linked against at build time ...
          pinentryLibraries = [
            pkgs.fontconfig
            pkgs.freetype
            pkgs.libxcb
            pkgs.libxkbcommon
          ];
          # ... and loaded at runtime (dlopen).
          pinentryRuntimeLibraries = [
            pkgs.libGL
            pkgs.vulkan-loader
            pkgs.wayland
          ];

          # The guided check against a real security key, asking with
          # `popup` unless told otherwise. Without one (the VM test, which
          # shouldn't have to build the popup) a prompt has to be named.
          # `fidoTools`: libfido2's command line tools, which the VM test
          # replaces to see what a machine with pcscd sees.
          ageCheck =
            {
              popup ? null,
              fidoTools ? pkgs.libfido2,
            }:
            pkgs.writeShellApplication {
              name = "skagent-age-check";
              runtimeInputs = [
                config.packages.default
                pkgs.age
                pkgs.coreutils
                pkgs.gawk
                pkgs.gnugrep
                pkgs.gnused
                pkgs.jq
                fidoTools
              ];
              runtimeEnv = lib.optionalAttrs (popup != null) { SKAGENT_CHECK_POPUP = popup; };
              text = builtins.readFile ./nix/age-check.sh;
            };
        in
        {
          nci = {
            toolchainConfig = ./rust-toolchain.toml;
            projects.${projectName} = {
              path = ./.;
              # Outputs are selected below instead of exported wholesale.
              export = false;
              numtideDevshell = "default";
              # Warnings fail every nix build of our crates, including the clippy
              # check. Registry dependencies cap their own lints, so this only
              # applies to code in this repository. Both derivations get the same
              # flags and inputs so cargo can reuse the prebuilt dependencies.
              # libfido2-sys runs bindgen against the system libfido2 headers.
              drvConfig = {
                env = {
                  RUSTFLAGS = "-D warnings";
                  # A real pinentry for tests/pinentry_tty.rs.
                  SKAGENT_TEST_PINENTRY_TTY = lib.getExe' pkgs.pinentry-tty "pinentry-tty";
                  # A TPM 2.0 simulator for skagent-tpm's tests.
                  SKAGENT_TEST_SWTPM = lib.getExe' pkgs.swtpm "swtpm";
                  # The property tests' inputs, the same in every build;
                  # outside of nix, every run draws new ones.
                  PROPTEST_RNG_SEED = "20261220";
                };
                mkDerivation = systemLibraries;
                package-func.args.src = cargoSourceForCrane;
              };
              depsDrvConfig = {
                env.RUSTFLAGS = "-D warnings";
                mkDerivation = systemLibraries;
                package-func.args.src = cargoSourceForCrane;
              };
            };
          };

          packages = {
            default = lib.addMetaAttrs {
              mainProgram = "skagent";
            } config.nci.outputs.skagent.packages.release;
            # age-plugin-skagent for systems without the agent (an initrd, a
            # rescue system): it asks the security key itself. Not installed
            # with the agent, whose own plugin has the same name: age finds a
            # plugin by the name in the identity.
            age-plugin-skagent-standalone =
              let
                crate = config.nci.outputs.skagent-age-standalone.packages.release;
              in
              pkgs.runCommand "age-plugin-skagent-standalone-${crate.version}"
                {
                  meta = {
                    description = "age-plugin-skagent for systems without the agent: asks the security key itself";
                    license = lib.licenses.mit;
                    mainProgram = "age-plugin-skagent";
                    platforms = lib.platforms.linux;
                  };
                }
                ''
                  install -Dm755 ${crate}/bin/skagent-age-standalone $out/bin/age-plugin-skagent
                '';
            # Test-only virtual security key (links AGPL-3.0 soft-fido2).
            testkey = lib.addMetaAttrs {
              mainProgram = "skagent-testkey";
            } config.nci.outputs.skagent-testkey.packages.release;
            # The popup (`--popup`), built with the agent's toolchain.
            pinentry =
              let
                toolchain = config.nci.toolchains.mkBuild pkgs;
              in
              pkgs.callPackage ./nix/pinentry.nix {
                rustPlatform = pkgs.makeRustPlatform {
                  cargo = toolchain;
                  rustc = toolchain;
                };
              };
            # A guided check of age identities and batches against a real
            # security key: `nix run .#age-check`.
            age-check = ageCheck { popup = lib.getExe config.packages.pinentry; };
            fido-check = pkgs.writeShellApplication {
              name = "skagent-fido-check";
              runtimeInputs = [
                config.packages.default
                libfido2
                pkgs.openssh
              ];
              text = ''exec ${lib.getExe pkgs.python3} -I ${./nix/fido-check.py} "$@"'';
            };
            # Pictures of the popup's every state, drawn by the popup in a VM.
            screenshots = import ./nix/screenshots {
              inherit pkgs lib;
              inherit (config.packages) pinentry;
            };
          };

          # Every crate contributes its test suite and its clippy run. The VM
          # tests drive the release binary with stock OpenSSH tools.
          checks =
            lib.mapAttrs' (name: output: lib.nameValuePair "tests-${name}" output.check) crateOutputs
            // lib.mapAttrs' (name: output: lib.nameValuePair "clippy-${name}" output.clippy) crateOutputs
            // {
              # The popup's own workspace; its tests run in the package build.
              clippy-pinentry = config.packages.pinentry.clippy;
              licenses-pinentry = config.packages.pinentry.licenses;
              tests-pinentry = config.packages.pinentry;
              vm-age = import ./nix/tests/age.nix {
                inherit pkgs;
                package = config.packages.default;
                testkey = config.packages.testkey;
              };
              vm-age-standalone = import ./nix/tests/age-standalone.nix {
                inherit pkgs;
                package = config.packages.default;
                standalone = config.packages.age-plugin-skagent-standalone;
                testkey = config.packages.testkey;
              };
              vm-age-any-of = import ./nix/tests/age-any-of.nix {
                inherit pkgs;
                package = config.packages.default;
                testkey = config.packages.testkey;
              };
              vm-age-check = import ./nix/tests/age-check.nix {
                inherit pkgs ageCheck;
                package = config.packages.default;
                testkey = config.packages.testkey;
              };
              vm-age-forwarding = import ./nix/tests/age-forwarding.nix {
                inherit pkgs;
                package = config.packages.default;
                testkey = config.packages.testkey;
              };
              vm-agent = import ./nix/tests/agent.nix {
                inherit pkgs;
                package = config.packages.default;
              };
              vm-batch = import ./nix/tests/batch.nix {
                inherit pkgs;
                package = config.packages.default;
                testkey = config.packages.testkey;
              };
              vm-pinentry = import ./nix/tests/pinentry.nix {
                inherit pkgs;
                package = config.packages.default;
                inherit (config.packages) pinentry testkey;
              };
              vm-popup = import ./nix/tests/popup.nix {
                inherit pkgs;
                package = config.packages.default;
                testkey = config.packages.testkey;
              };
              vm-plugging = import ./nix/tests/plugging.nix {
                inherit pkgs;
                package = config.packages.default;
                testkey = config.packages.testkey;
              };
              vm-git-signing = import ./nix/tests/git-signing.nix {
                inherit pkgs;
                package = config.packages.default;
                testkey = config.packages.testkey;
              };
              vm-signing = import ./nix/tests/signing.nix {
                inherit pkgs;
                package = config.packages.default;
                testkey = config.packages.testkey;
              };
              vm-ssh-derived = import ./nix/tests/ssh-derived.nix {
                inherit pkgs;
                package = config.packages.default;
                testkey = config.packages.testkey;
              };
              vm-ssh-post-quantum = import ./nix/tests/ssh-post-quantum.nix {
                inherit pkgs;
                package = config.packages.default;
                testkey = config.packages.testkey;
              };
              vm-ssh-mldsa87 = import ./nix/tests/ssh-post-quantum.nix {
                inherit pkgs;
                package = config.packages.default;
                testkey = config.packages.testkey;
                next = true;
              };
              vm-ssh-per-host = import ./nix/tests/ssh-per-host.nix {
                inherit pkgs;
                package = config.packages.default;
                testkey = config.packages.testkey;
              };
              vm-wizard = import ./nix/tests/wizard.nix {
                inherit pkgs;
                package = config.packages.default;
                testkey = config.packages.testkey;
              };
              vm-ssh-batch = import ./nix/tests/ssh-batch.nix {
                inherit pkgs;
                package = config.packages.default;
                testkey = config.packages.testkey;
              };
              vm-ssh-batch-mldsa87 = import ./nix/tests/ssh-batch.nix {
                inherit pkgs;
                package = config.packages.default;
                testkey = config.packages.testkey;
                next = true;
              };
              vm-destinations = import ./nix/tests/destinations.nix {
                inherit pkgs;
                package = config.packages.default;
                testkey = config.packages.testkey;
              };
              home-manager-options = import ./nix/tests/home-manager-options.nix {
                inherit lib pkgs;
                inherit (inputs.home-manager.lib) homeManagerConfiguration;
                skagentModule = inputs.self.homeModules.default;
              };
              vm-home-manager = import ./nix/tests/home-manager.nix {
                inherit pkgs;
                inherit (config.packages) testkey;
                homeManager = inputs.home-manager.nixosModules.home-manager;
                skagentModule = inputs.self.homeModules.default;
              };
              vm-loading = import ./nix/tests/loading.nix {
                inherit pkgs;
                package = config.packages.default;
                testkey = config.packages.testkey;
              };
              vm-multiple-keys = import ./nix/tests/multiple-keys.nix {
                inherit pkgs;
                package = config.packages.default;
                testkey = config.packages.testkey;
              };
              vm-fido-check = import ./nix/tests/fido-check.nix {
                inherit pkgs;
                package = config.packages.default;
                check = config.packages.fido-check;
                testkey = config.packages.testkey;
              };
              vm-testkey = import ./nix/tests/testkey.nix {
                inherit pkgs;
                testkey = config.packages.testkey;
              };
              license-boundary = pkgs.callPackage ./nix/license-boundary.nix {
                cargoLock = ./Cargo.lock;
                shippedCrates = [
                  "skagent"
                  "skagent-age"
                  "skagent-age-plugin"
                  "skagent-age-standalone"
                  "skagent-control"
                  "skagent-core"
                  "skagent-fido"
                  "skagent-fds"
                  "skagent-popup"
                  "skagent-secret"
                  "skagent-tpm"
                ];
                forbiddenPrefixes = [
                  "soft-fido2"
                  "skagent-testkey"
                ];
              };
              # The standalone plugin goes into initrds: nothing of the
              # agent's in it, no runtime, no D-Bus, no command line parser.
              standalone-dependencies = pkgs.callPackage ./nix/license-boundary.nix {
                name = "standalone-dependencies";
                what = "what only the agent needs";
                cargoLock = ./Cargo.lock;
                shippedCrates = [ "skagent-age-standalone" ];
                forbiddenNames = [ "skagent" ];
                forbiddenPrefixes = [
                  "clap"
                  "skagent-fds"
                  "skagent-popup"
                  "skagent-tpm"
                  "ssh-agent-lib"
                  "tokio"
                  "tracing"
                  "tss-esapi"
                  "zbus"
                ];
              };
              # Known vulnerabilities in either lockfile, against the
              # advisories pinned in flake.lock: offline, so the result
              # changes with an update of that input, not with the date.
              # Unmaintained and unsound crates are reported, not failed on.
              advisories =
                pkgs.runCommand "skagent-advisories"
                  {
                    nativeBuildInputs = [ pkgs.cargo-audit ];
                  }
                  ''
                    export HOME=$TMPDIR
                    for lockfile in ${./Cargo.lock} ${./pinentry/Cargo.lock}; do
                      echo "checking $lockfile"
                      cargo-audit audit --db ${inputs.advisory-db} --no-fetch --stale --no-yanked --file "$lockfile"
                    done
                    touch $out
                  '';
              # The workspace's rust-version, which it promises to build
              # with, and which the checks above (on the pinned toolchain)
              # don't show: clippy's incompatible_msrv knows the standard
              # library's APIs, not the language. Compiled, not linted: a
              # lint the older compiler doesn't know isn't a failure.
              msrv =
                let
                  promised = (lib.importTOML ./Cargo.toml).workspace.package.rust-version;
                  release = if lib.length (lib.splitVersion promised) == 2 then "${promised}.0" else promised;
                in
                cargoCommand {
                  name = "msrv";
                  toolchain = (inputs.nci.inputs.rust-overlay.lib.mkRustBin { } pkgs).stable.${release}.minimal;
                  command = "cargo check --workspace --all-targets --locked --offline";
                };
              # Check features in isolation: the agent enables Tokio I/O; core must not.
              core-features = cargoCommand {
                name = "core-features";
                toolchain = config.nci.toolchains.mkBuild pkgs;
                command = ''
                  cargo tree -p skagent-core --edges normal,features --prefix none --locked --offline > graph
                  grep -Fx 'tokio feature "sync"' graph
                  if grep '^tokio feature ' graph | grep -v '^tokio feature "sync"'; then exit 1; fi
                  if grep -E '^(skagent|skagent-(fido|fds|tpm)|ssh-agent-lib|zbus) v' graph; then exit 1; fi
                '';
              };
              # The documentation `cargo doc` makes of every crate, without a
              # warning: no link that is broken or leads to a private item.
              docs = cargoCommand {
                name = "docs";
                toolchain = config.nci.toolchains.mkBuild pkgs;
                command = ''RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked --offline'';
              };
              # The GitHub workflows, their shell steps through shellcheck.
              workflows =
                pkgs.runCommand "skagent-workflows"
                  {
                    nativeBuildInputs = [
                      pkgs.actionlint
                      pkgs.shellcheck
                    ];
                  }
                  ''
                    actionlint -no-color ${./.github/workflows}/*.yml
                    touch $out
                  '';
              plugin-libraries = pkgs.callPackage ./nix/plugin-libraries.nix {
                plugin = "${config.packages.default}/bin/age-plugin-skagent";
                standalone = lib.getExe config.packages.age-plugin-skagent-standalone;
              };
            };

          devshells.default = {
            packages = [
              config.treefmt.build.wrapper
              # ssh-add / ssh-keygen to poke at a running agent
              pkgs.openssh
              libfido2
              pkgs.pkg-config
              (lib.getDev pkgs.tpm2-tss)
              # skagent-tpm's tests run the TPM 2.0 simulator.
              pkgs.swtpm
            ]
            # skagent-pinentry's own workspace in pinentry/.
            ++ map lib.getDev pinentryLibraries;
            env = [
              {
                # Some of GPUI's -sys crates link by name, without pkg-config.
                name = "LIBRARY_PATH";
                value = lib.makeLibraryPath pinentryLibraries;
              }
              {
                # The design's fonts, built into skagent-pinentry as in the package.
                name = "SKAGENT_PINENTRY_FONTS";
                value = "${pkgs.inter}/share/fonts/truetype/Inter.ttc:${pkgs.jetbrains-mono}/share/fonts/truetype/JetBrainsMono-Regular.ttf";
              }
              {
                # For running skagent-pinentry from pinentry/target.
                name = "SKAGENT_PINENTRY_LIBRARY_PATH";
                value = lib.makeLibraryPath (pinentryLibraries ++ pinentryRuntimeLibraries);
              }
              {
                # A real pinentry for tests/pinentry_tty.rs, as in the nix builds.
                name = "SKAGENT_TEST_PINENTRY_TTY";
                value = lib.getExe' pkgs.pinentry-tty "pinentry-tty";
              }
              {
                # The TPM 2.0 simulator for skagent-tpm's tests, as in the nix builds.
                name = "SKAGENT_TEST_SWTPM";
                value = lib.getExe' pkgs.swtpm "swtpm";
              }
              # What rustPlatform.bindgenHook sets up inside nix builds, for
              # cargo builds of libfido2-sys in the shell.
              {
                name = "LIBCLANG_PATH";
                value = "${lib.getLib libclang}/lib";
              }
              {
                name = "BINDGEN_EXTRA_CLANG_ARGS";
                value = "-isystem ${lib.getLib libclang}/lib/clang/${lib.versions.major libclang.version}/include -isystem ${lib.getDev pkgs.stdenv.cc.libc}/include -isystem ${lib.getDev pkgs.openssl}/include";
              }
            ];
          };

          treefmt = {
            projectRootFile = "flake.nix";
            programs = {
              deadnix.enable = true;
              nixfmt.enable = true;
              statix.enable = true;
              taplo.enable = true;
              rustfmt = {
                enable = true;
                edition = "2024";
              };
            };
          };
        };
    };
}
