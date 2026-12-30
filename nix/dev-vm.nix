# Only the devshell's vm command uses this impure entry point. Import just
# the binaries, not target/. Never use them in flake checks or shipped packages.
{ bins }:
let
  flake = builtins.getFlake ("git+file://" + toString ../.);
  pkgs = flake.inputs.nixpkgs.legacyPackages.${builtins.currentSystem};
  inherit (pkgs) lib;
  libfido2 = pkgs.libfido2.override { withPcsclite = false; };
  # The devshell already links to the Nix store. An imported file alone has
  # no store dependencies: name the runtime libraries so Nix retains them
  # in the guest. The standalone plugin must have a separate bin directory.
  install =
    mainProgram: programs: libraries:
    pkgs.runCommand "${mainProgram}-dev"
      {
        meta = { inherit mainProgram; };
        nativeBuildInputs = [ pkgs.patchelf ];
        rpath = lib.makeLibraryPath (
          [
            pkgs.stdenv.cc.cc.lib
            pkgs.stdenv.cc.libc
          ]
          ++ libraries
        );
      }
      (
        lib.concatMapStringsSep "\n" (program: ''
          install -Dm755 ${
            builtins.path {
              path = /. + "${bins}/${program}";
              name = program;
            }
          } "$out/bin/${program}"
          patchelf --set-rpath "$rpath" "$out/bin/${program}"
          patchelf --shrink-rpath "$out/bin/${program}"
        '') programs
      );
  package =
    install "skagent"
      [ "skagent" "age-plugin-skagent" ]
      [ libfido2 pkgs.tpm2-tss pkgs.openssl ];
  tools = import ./check-tools.nix { inherit pkgs package libfido2; };
in
import ./tests {
  inherit pkgs package;
  testkey = install "skagent-testkey" [ "skagent-testkey" ] [ ];
  standalone = pkgs.runCommand "standalone-dev" { } ''
    install -Dm755 ${
      install "skagent-age-standalone" [ "skagent-age-standalone" ] [ libfido2 ]
    }/bin/skagent-age-standalone "$out/bin/age-plugin-skagent"
  '';
  pinentry = flake.packages.${builtins.currentSystem}.pinentry;
  inherit (tools) ageCheck;
  check = tools.fido-check;
  homeManager = flake.inputs.home-manager.nixosModules.home-manager;
  skagentModule = {
    imports = [ flake.homeModules.default ];
    services.skagent.package = package;
  };
}
