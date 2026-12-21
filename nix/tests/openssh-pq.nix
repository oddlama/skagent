# Test-only upstream OpenSSH with ssh-mldsa87-p384. Drop this pin once the
# flake's OpenSSH supports it; never replace the user's SSH client or daemon.
pkgs:
let
  rev = "2998435b4271ef9941e63ebb1d8b258af2939ef2";
in
pkgs.openssh.overrideAttrs {
  # The snapshot still reports 10.6p2, so the version check alone isn't enough.
  pname = "openssh-snapshot-${builtins.substring 0 8 rev}";
  version = "10.6p2";
  installCheckPhase = ''
    $out/bin/sshd -V
    $out/bin/ssh -Q key | grep -Fx ssh-mldsa87-p384
  '';
  src = pkgs.fetchzip {
    url = "https://codeload.github.com/openssh/openssh-portable/tar.gz/${rev}";
    extension = "tar.gz";
    hash = "sha256-JRqC26b9KUN4+kKk1qWNos27TkToA0hEw0viT3iqk9I=";
  };
}
