# One suite registry for flake checks and the incremental devshell runner.
# Only the binaries differ. Keep the driver, hardware and assertions identical.
{
  pkgs,
  package,
  testkey,
  standalone,
  pinentry,
  ageCheck,
  check,
  homeManager,
  skagentModule,
}:
let
  common = { inherit pkgs package testkey; };
  regular = [
    "age"
    "age-any-of"
    "age-forwarding"
    "batch"
    "destinations"
    "git-signing"
    "loading"
    "multiple-keys"
    "plugging"
    "popup"
    "signing"
    "ssh-batch"
    "ssh-derived"
    "ssh-per-host"
    "ssh-post-quantum"
    "wizard"
  ];
  suites = pkgs.lib.genAttrs regular (name: import (./. + "/${name}.nix") common) // {
    agent = import ./agent.nix { inherit pkgs package; };
    testkey = import ./testkey.nix { inherit pkgs testkey; };
    age-check = import ./age-check.nix (common // { inherit ageCheck; });
    age-standalone = import ./age-standalone.nix (common // { inherit standalone; });
    fido-check = import ./fido-check.nix (common // { inherit check; });
    home-manager = import ./home-manager.nix {
      inherit
        pkgs
        testkey
        homeManager
        skagentModule
        ;
    };
    pinentry = import ./pinentry.nix (common // { inherit pinentry; });
    ssh-batch-mldsa87 = import ./ssh-batch.nix (common // { next = true; });
    ssh-mldsa87 = import ./ssh-post-quantum.nix (common // { next = true; });
  };
in
pkgs.lib.mapAttrs' (name: suite: pkgs.lib.nameValuePair "vm-${name}" suite) suites
