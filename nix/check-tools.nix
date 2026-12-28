# Use the same agent in the check scripts as in the VM driving them.
{
  pkgs,
  package,
  libfido2,
}:
{
  # The VM replaces the fido tools to simulate a machine with pcscd and
  # supplies its own prompt, keeping the graphical popup out of the build.
  ageCheck =
    {
      popup ? null,
      fidoTools ? pkgs.libfido2,
    }:
    pkgs.writeShellApplication {
      name = "skagent-age-check";
      runtimeInputs = [
        package
        pkgs.age
        pkgs.coreutils
        pkgs.gawk
        pkgs.gnugrep
        pkgs.gnused
        pkgs.jq
        fidoTools
      ];
      runtimeEnv = pkgs.lib.optionalAttrs (popup != null) { SKAGENT_CHECK_POPUP = popup; };
      text = builtins.readFile ./age-check.sh;
    };
  fido-check = pkgs.writeShellApplication {
    name = "skagent-fido-check";
    runtimeInputs = [
      package
      libfido2
      pkgs.openssh
    ];
    text = ''exec ${pkgs.lib.getExe pkgs.python3} -I ${./fido-check.py} "$@"'';
  };
}
