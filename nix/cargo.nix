# Keep nci's shared dependency builds, but give each final derivation only
# its local dependency closure and (for tests/clippy) its own tests. In
# particular no Cargo test fixture is an input to a VM's release binaries.
{
  lib,
  pkgs,
  outputs,
}:
let
  packages = (lib.importTOML ../Cargo.lock).package;
  closure = import ./locked-closure.nix { inherit lib; } packages;
  members = builtins.attrNames (
    lib.filterAttrs (_: type: type == "directory") (builtins.readDir ../crates)
  );
  source =
    name: tests:
    let
      dependencies = closure [ name ];
      member =
        other:
        let
          dir = ../crates + "/${other}";
        in
        if !(builtins.elem other dependencies) then
          dir + "/Cargo.toml"
        else if tests && name == other then
          dir
        else
          lib.fileset.difference dir (lib.fileset.maybeMissing (dir + "/tests"));
    in
    lib.fileset.toSource {
      root = ../.;
      fileset = lib.fileset.unions (
        [
          ../Cargo.toml
          ../Cargo.lock
          ../clippy.toml
        ]
        ++ map member members
      );
    };

  # --locked needs every workspace manifest and Cargo requires each to have
  # a target. Fail loudly if Cargo ever tries to build an omitted member.
  scoped =
    name: tests: package:
    (package.extendModules {
      modules = [
        {
          package-func.args = {
            src = lib.mkOverride 30 (source name tests);
            postPatch = ''
              for manifest in crates/*/Cargo.toml; do
                dir=''${manifest%/*}
                if [[ ! -d $dir/src ]]; then
                  mkdir "$dir/src"
                  echo 'compile_error!("crate outside the selected Cargo.lock closure");' > "$dir/src/lib.rs"
                fi
              done
            '';
          }
          // lib.optionalAttrs (!tests) { doCheck = lib.mkForce false; };
        }
      ];
    }).config.public;
  crates = lib.mapAttrs (name: output: {
    release = scoped name false output.packages.release;
    check = scoped name true output.check;
    clippy = scoped name true output.clippy;
  }) outputs;
in
{
  checks =
    lib.mapAttrs' (name: crate: lib.nameValuePair "tests-${name}" crate.check) crates
    // lib.mapAttrs' (name: crate: lib.nameValuePair "clippy-${name}" crate.clippy) crates
    // {
      # Inspect the actual inputs, not a second approximation of the filter.
      # No Rust build or VM is needed to detect a widened source again.
      cargo-inputs =
        let
          src = drv: drv.config.package-func.args.src;
          agent = src crates.skagent.release;
          tests = src crates.skagent.check;
          device = src crates.skagent-testkey.release;
        in
        pkgs.runCommand "skagent-cargo-inputs" { } ''
          test -f ${agent}/crates/skagent/src/main.rs
          test -f ${agent}/crates/skagent-fido/src/lib.rs
          test ! -e ${agent}/crates/skagent/tests
          test ! -e ${agent}/crates/skagent-testkey/src
          test -f ${tests}/crates/skagent/tests/openssh.rs
          test ! -e ${tests}/crates/skagent-fido/tests
          test -f ${device}/crates/skagent-testkey/src/main.rs
          test ! -e ${device}/crates/skagent/src
          touch "$out"
        '';
    };
  # The VMs can run in parallel with cargo test. The public package still
  # requires a green suite and points to exactly the binaries the VMs run.
  binaries = name: crates.${name}.release;
  tested =
    name:
    let
      inherit (crates.${name}) release check;
    in
    pkgs.runCommand "${name}-${release.version}"
      {
        inherit (release) meta version;
        testedBy = check;
      }
      ''
        mkdir -p "$out"
        ln -s ${release}/bin "$out/bin"
      '';
}
