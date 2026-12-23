# Fails if one of `shippedCrates` depends, directly or transitively, on a
# crate it has to stay clear of: by default the ones that may only be used
# by tests (soft-fido2 is AGPL-3.0). Walks Cargo.lock, so it covers every
# target and feature combination cargo resolved, build and test dependencies
# included.
{
  lib,
  runCommand,
  cargoLock,
  shippedCrates,
  # Crates that mustn't be reached: every name that starts with one of
  # these, and exactly these names.
  forbiddenPrefixes ? [ ],
  forbiddenNames ? [ ],
  name ? "license-boundary",
  # What the forbidden crates are, for the error.
  what ? "test-only crates",
}:
let
  lock = builtins.fromTOML (builtins.readFile cargoLock);
  closure = import ./locked-closure.nix { inherit lib; };
  fixture = closure [
    {
      name = "root";
      version = "1";
      dependencies = [ "library 2 (registry:a)" ];
    }
    {
      name = "library";
      version = "1";
      dependencies = [ "forbidden" ];
    }
    {
      name = "library";
      version = "2";
      source = "registry:a";
    }
    {
      name = "library";
      version = "2";
      source = "registry:b";
      dependencies = [ "forbidden" ];
    }
    {
      name = "forbidden";
      version = "1";
    }
  ];
  fails = root: !(builtins.tryEval (builtins.deepSeq (fixture [ root ]) true)).success;
  reachable = closure lock.package shippedCrates;
  forbidden = builtins.filter (
    crate:
    builtins.any (prefix: lib.hasPrefix prefix crate) forbiddenPrefixes
    || builtins.elem crate forbiddenNames
  ) reachable;
in
assert fails "missing" && fails "library" && fails "library 2";
assert
  fixture [ "root" ] == [
    "root"
    "library"
  ];
assert
  fixture [ "library 1" ] == [
    "library"
    "forbidden"
  ];
runCommand name { } (
  if forbidden == [ ] then
    ''
      echo "${toString (builtins.length reachable)} crates reachable from ${toString shippedCrates}, none of them ${what}"
      touch $out
    ''
  else
    ''
      echo "${toString shippedCrates} depend on ${what}: ${toString forbidden}" >&2
      exit 1
    ''
)
