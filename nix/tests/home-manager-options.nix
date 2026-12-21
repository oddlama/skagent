# The home-manager module's prompt options, checked at evaluation: what
# `skagent serve` gets, and which combinations are refused. The VM tests run
# the arguments themselves (home-manager.nix, pinentry.nix).
#
# No VM. The module's prompt options, evaluated: the popup by default, a named
# pinentry or askpass instead of it, pinentry-qt with the popup turned off,
# and the combination it refuses; the popup style options, whose generated
# file goes through `skagent check-config` while the check builds.
{
  lib,
  pkgs,
  homeManagerConfiguration,
  skagentModule,
}:
let
  home =
    settings:
    (homeManagerConfiguration {
      inherit pkgs;
      modules = [
        skagentModule
        {
          home = {
            username = "alice";
            homeDirectory = "/home/alice";
            stateVersion = "26.05";
          };
          services.skagent = {
            enable = true;
          }
          // settings;
        }
      ];
    }).config;

  # The command line (a list once merged), as text: comparing it needs no
  # program built.
  execStart =
    settings:
    builtins.unsafeDiscardStringContext (
      lib.concatStringsSep "\n" (
        lib.toList (home settings).systemd.user.services.skagent.Service.ExecStart
      )
    );
  # home-manager throws on failed assertions when the configuration is read.
  evaluates = settings: (builtins.tryEval (builtins.deepSeq (execStart settings) true)).success;

  # A derived key's line as `skagent ssh new` prints it; its fingerprint is
  # the key's name below.
  derivedLine = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGiJCjPpSFYa7lemOHTxu9IJXuXmylC4PyzESWXJGfY6 skagent:v1:portable:unlocked:3f2a9c4e1b7d8605a1c2e3f4b5a69788 work laptop";

  # Every style setting, so the generated file goes through `skagent
  # check-config` with all of them. And a security key with a name and an
  # emoji, one with an emoji alone, and one named by its pairing, a key
  # with every setting of when it signs without a touch, and a derived key
  # on a security key of its own.
  styled = {
    keys."SHA256:4NU8jDPeifwDQZBds3tPVzsluIgQ6CTN6zoxKMzxIkQ" = {
      label = "github-work";
      touchLogins = "local";
      touchSignatures = "batch";
      forwarded = "refuse";
    };
    keys."SHA256:m8goYKGdUIe3lhgGzUX2JuwTkqu07D4W+EUzkpaLOZk" = {
      derived = derivedLine;
      securityKey = "12345678";
      destinations = [
        "github.com"
        "jump>alice@build.internal"
      ];
    };
    securityKeys = {
      "12345678" = {
        name = "Desk 5C NFC";
        emoji = "🦊";
      };
      "23456789".emoji = "🐢";
      "pairing-9f86d081884c7d65".name = "Travel key";
    };
    popup = {
      enable = true;
      renderer = "gpu";
      appearance = "dark";
      font = "IBM Plex Sans";
      monospaceFont = "Iosevka";
      fontFeatures = {
        cv11 = true;
        ss01 = 1;
      };
      monospaceFontFeatures.zero = true;
      scale = 1.25;
      detailsKey = "control";
      light.accent = "#2f6feb";
      dark = lib.genAttrs [
        "surface"
        "text"
        "accent"
        "success"
        "warning"
        "error"
        "secondary-text"
        "muted-text"
        "faint-text"
        "message-text"
        "placeholder"
        "border"
        "field"
        "field-error"
        "field-warning"
        "field-active"
        "field-border"
        "pressed"
        "on-accent"
        "on-success"
        "on-warning"
        "avatar"
        "avatar-missing"
        "device"
        "ring-track"
        "ring-close"
        "ring-close-track"
        "fuse"
        "fuse-track"
        "fuse-end"
        "chip"
        "chip-warning"
        "card"
        "card-border"
        "card-line"
        "card-line-soft"
        "mark"
        "mark-text"
        "accent-text"
        "warning-text"
        "error-text"
        "success-text"
      ] (_: "#88c0d0");
    };
  };
  operations =
    (home {
      age.enable = false;
      cache.rules = [
        {
          application = "ssh:lab,work";
          lifetime = "5m";
        }
      ];
      batch.lifetime = "3m";
      plugInTimeout = "9s";
    }).xdg.configFile."skagent/config.toml".source;
  styledConfig = (home styled).xdg.configFile."skagent/config.toml".source;

  popupExe = builtins.unsafeDiscardStringContext (
    lib.getExe (home { }).services.skagent.popup.package
  );

  # Whether the popup is among the packages of a home with `settings`,
  # without building it.
  installsPopup =
    settings:
    lib.any (package: lib.getName package == "skagent-pinentry") (home settings).home.packages;

  checks = {
    "the popup by default" =
      lib.hasInfix ''"--popup" "${popupExe}"'' (execStart { })
      && !lib.hasInfix ''"--pinentry"'' (execStart { })
      && installsPopup { };
    # Who names a prompt gets that one, without having to turn the popup off.
    "a pinentry that is named asks instead of the popup" =
      let
        settings.pinentry.package = pkgs.pinentry-gnome3;
      in
      lib.hasInfix ''"--pinentry" "${builtins.unsafeDiscardStringContext (lib.getExe pkgs.pinentry-gnome3)}"'' (
        execStart settings
      )
      && !lib.hasInfix ''"--popup"'' (execStart settings)
      && !installsPopup settings;
    "without the popup, pinentry-qt asks" =
      lib.hasInfix ''"--pinentry" "${builtins.unsafeDiscardStringContext (lib.getExe pkgs.pinentry-qt)}"''
        (execStart {
          popup.enable = false;
        })
      && !lib.hasInfix ''"--popup"'' (execStart {
        popup.enable = false;
      });
    "the popup that is turned on wins over a named pinentry" =
      let
        settings = {
          popup.enable = true;
          pinentry.package = pkgs.pinentry-gnome3;
        };
      in
      lib.hasInfix ''"--popup" "${popupExe}"'' (execStart settings)
      && !lib.hasInfix ''"--pinentry"'' (execStart settings);
    "the popup defaults to this flake's skagent-pinentry" =
      lib.hasSuffix "/bin/skagent-pinentry" popupExe;
    "persistent settings are not launch arguments" =
      !lib.hasInfix "--pin-policy" (execStart { }) && !lib.hasInfix "--batch-lifetime" (execStart { });
    "askpass asks instead of the popup and pinentry" =
      let
        command = execStart {
          askpass = "/bin/askpass";
        };
      in
      lib.hasInfix ''"--askpass" "/bin/askpass"'' command
      && !lib.hasInfix ''"--popup"'' command
      && !lib.hasInfix ''"--pinentry"'' command;
    # Built by the check below: `skagent check-config` passes on the result.
    "the popup style lands in the configuration file" =
      lib.hasInfix "skagent-config.toml" (execStart styled)
      && (home styled).xdg.configFile."skagent/config.toml".source == styledConfig;
    "colour names are checked when evaluating" =
      !evaluates {
        popup.dark.acent = "#88c0d0";
      };
    "colours are checked when evaluating" =
      !evaluates {
        popup.dark.accent = "88c0d0";
      };
    "a security key is named by its serial or its pairing, by nothing else" =
      !evaluates {
        securityKeys."pairing-xyz".name = "Typo";
      };
    "both named sockets exist even without age" =
      lib.all
        (
          enable:
          let
            units =
              (home {
                age.enable = enable;
                instance = "lab";
              }).systemd.user;
          in
          units.sockets.skagent-control.Socket.FileDescriptorName == "control"
          && units.sockets.skagent-control.Socket.ListenStream == "%t/skagent/lab/control.sock"
          && units.sockets.skagent.Socket.ListenStream == "%t/skagent/lab/ssh.sock"
          && units.sockets.skagent.Socket.FileDescriptorName == "ssh"
          &&
            units.services.skagent.Unit.Requires == [
              "skagent.socket"
              "skagent-control.socket"
            ]
        )
        [
          true
          false
        ];
    "instance is one component" = !evaluates { instance = "a/b"; };
    "age forwarding is refused without the age socket" =
      !evaluates {
        age.enable = false;
        age.forwarding = true;
      };
    # Each works alone (above), so it's the combination that is refused.
    "the popup and askpass are refused together" =
      !evaluates {
        popup.enable = true;
        askpass = "/bin/askpass";
      };
  };
  failed = lib.attrNames (lib.filterAttrs (_: passed: !passed) checks);
in
pkgs.runCommand "home-manager-options" { } (
  if failed == [ ] then
    ''
      grep -qx 'enable = false' ${operations}
      grep -qx 'lifetime = "3m"' ${operations}
      grep -qx 'application = "ssh:lab,work"' ${operations}
      grep -qx 'plug-in-timeout = "9s"' ${operations}
      # Building ${styledConfig} ran `skagent check-config` on it.
      grep -qx 'scale = 1.25' ${styledConfig}
      grep -qx 'appearance = "dark"' ${styledConfig}
      grep -qx 'renderer = "gpu"' ${styledConfig}
      grep -qx 'details-key = "control"' ${styledConfig}
      grep -qx 'ring-close-track = "#88c0d0"' ${styledConfig}
      grep -qx 'muted-text = "#88c0d0"' ${styledConfig}
      grep -qx 'emoji = "🐢"' ${styledConfig}
      grep -qx 'name = "Desk 5C NFC"' ${styledConfig}
      grep -qx 'touch-logins = "local"' ${styledConfig}
      grep -qx 'touch-signatures = "batch"' ${styledConfig}
      grep -qx 'forwarded = "refuse"' ${styledConfig}
      grep -qxF 'derived = "${derivedLine}"' ${styledConfig}
      grep -qx 'security-key = "12345678"' ${styledConfig}
      grep -qxF 'destinations = ["github.com", "jump>alice@build.internal"]' ${styledConfig}
      grep -qE '^\[security-keys\."?pairing-9f86d081884c7d65"?\]$' ${styledConfig}
      echo "${toString (lib.length (lib.attrNames checks))} checks passed"
      touch $out
    ''
  else
    ''
      echo "failed: ${lib.concatStringsSep "; " failed}" >&2
      exit 1
    ''
)
