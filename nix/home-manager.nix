# home-manager module: skagent as a socket-activated systemd user service.
#
# The socket exists from login on; the agent starts with the first client,
# with the user manager's environment at that moment (WAYLAND_DISPLAY,
# DISPLAY, the session bus), which pinentry and the touch notification use.
# It stops with the graphical session, taking cached PINs along; the keys it
# had are remembered and offered again by the next session's agent.
{
  config,
  lib,
  options,
  pkgs,
  ...
}:
let
  cfg = config.services.skagent;
  inherit (lib) mkOption types;

  # Whether the configuration names a pinentry itself: then that one asks,
  # not the popup. The option's own default has the lowest priority there is.
  pinentryChosen =
    options.services.skagent.pinentry.package.highestPrio < (lib.mkOptionDefault null).priority;

  socketName = "skagent/${cfg.instance}/ssh.sock";
  controlSocketName = "skagent/${cfg.instance}/control.sock";
  sockets = [
    "skagent.socket"
    "skagent-control.socket"
  ];
  exe = lib.getExe cfg.package;

  duration = types.strMatching "0|[0-9]+[smh]";

  # Quoted for Exec* lines, like nixpkgs' utils.escapeSystemdExecArg: JSON
  # strings are valid systemd quoting; % and $ are doubled so no specifier or
  # variable gets expanded.
  execArgs = lib.concatMapStringsSep " " (
    arg: lib.replaceStrings [ "%" "$" ] [ "%%" "$$" ] (builtins.toJSON arg)
  );

  selectors =
    policy:
    lib.filter (name: policy.${name} != null) [
      "application"
      "fingerprint"
    ];
  # The colours of `[popup.light]` and `[popup.dark]`, as skagent_popup's
  # `Token::name` spells them; `skagent check-config` below fails the build
  # if they ever drift apart.
  colorNames = [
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
  ];
  color = types.strMatching "#([0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})";
  colorsOption =
    mode:
    mkOption {
      type = types.submodule {
        options = lib.genAttrs colorNames (
          name:
          mkOption {
            type = types.nullOr color;
            default = null;
            description = "The ${mode} theme's `${name}` colour.";
          }
        );
      };
      default = { };
      example = {
        surface = "#2e3440";
        accent = "#88c0d0";
      };
      description = ''
        Colours of the ${mode} theme, over the design's: `#rgb`, `#rrggbb`
        or `#rrggbbaa`. A colour you leave unset stays the design's, unless
        a colour it's made from changed: then it's mixed anew (borders and
        tints from `surface` and `text`, icons on `accent` in whichever of
        them stands out). The six base colours are `surface`, `text`,
        `accent`, `success`, `warning` and `error`.
      '';
    };
  features = types.attrsOf (types.either types.bool types.ints.unsigned);

  soundOption =
    description:
    mkOption {
      type = types.nullOr types.path;
      default = null;
      inherit description;
    };
  popupSounds = lib.filterAttrs (_: value: value != null) {
    inherit (cfg.popup.sounds)
      default
      pin
      touch
      failed
      remote
      ;
    plug-in = cfg.popup.sounds.plugIn;
  };
  # The player only where there is something to play: it is PipeWire's.
  hasSounds = popupSounds != { } || lib.any (key: key.sound != null) (lib.attrValues cfg.keys);

  popupSettings = lib.filterAttrs (_: value: value != null && value != { }) {
    renderer = if cfg.popup.renderer == "auto" then null else cfg.popup.renderer;
    appearance = if cfg.popup.appearance == "system" then null else cfg.popup.appearance;
    inherit (cfg.popup) font scale;
    details-key = if cfg.popup.detailsKey == "alt" then null else cfg.popup.detailsKey;
    monospace-font = cfg.popup.monospaceFont;
    font-features = cfg.popup.fontFeatures;
    monospace-font-features = cfg.popup.monospaceFontFeatures;
    light = lib.filterAttrs (_: value: value != null) cfg.popup.light;
    dark = lib.filterAttrs (_: value: value != null) cfg.popup.dark;
    sounds = lib.optionalAttrs hasSounds (popupSounds // { inherit (cfg.popup.sounds) player; });
  };

  # Only what's set: the agent refuses unknown or empty settings.
  generatedConfig = (pkgs.formats.toml { }).generate "skagent-config.toml" (
    {
      agent = {
        secret-memory = cfg.secretMemory;
        plug-in-timeout = cfg.plugInTimeout;
        touch-notification = cfg.touchNotification;
        inherit (cfg) pairing;
        known-hosts = cfg.knownHosts;
      };
      cache = {
        inherit (cfg.cache) lifetime;
        rules = map (policy: lib.filterAttrs (_: value: value != null) policy) cfg.cache.rules;
      }
      // lib.optionalAttrs (cfg.cache.idle != null) { inherit (cfg.cache) idle; };
      inherit (cfg) batch age;
      keys = lib.mapAttrs (
        _: key:
        lib.filterAttrs (_: value: value != null) {
          inherit (key)
            emoji
            label
            forwarded
            derived
            destinations
            sound
            ;
          touch-logins = key.touchLogins;
          touch-signatures = key.touchSignatures;
          security-key = key.securityKey;
        }
      ) cfg.keys;
      security-keys = lib.mapAttrs (
        _: securityKey: lib.filterAttrs (_: value: value != null) securityKey
      ) cfg.securityKeys;
    }
    // lib.optionalAttrs (popupSettings != { }) { popup = popupSettings; }
  );

  # Checked while home-manager builds: anything `skagent serve` would refuse
  # or skip (a feature tag that isn't one, ...) fails the switch instead.
  configFile = pkgs.runCommand "skagent-config.toml" { } ''
    ${exe} check-config --config ${generatedConfig} > /dev/null
    cp ${generatedConfig} $out
  '';

  serveArgs = [
    "serve"
    "--config"
    "${configFile}"
  ]
  ++ (
    if cfg.popup.enable then
      [
        "--popup"
        (lib.getExe cfg.popup.package)
      ]
    else if cfg.askpass != null then
      [
        "--askpass"
        "${cfg.askpass}"
      ]
    else
      [
        "--pinentry"
        (lib.getExe cfg.pinentry.package)
      ]
  )
  ++ [
    "--instance"
    cfg.instance
  ]
  ++ cfg.extraArgs;
in
{
  options.services.skagent = {
    enable = lib.mkEnableOption "skagent, a FIDO2 ssh-agent with resident keys, derived post-quantum SSH keys and an age plugin";

    instance = mkOption {
      type = types.strMatching "[a-zA-Z0-9_][a-zA-Z0-9_-]{0,31}";
      default = "default";
      description = "The instance whose sockets and inventory to use.";
    };
    knownHosts = mkOption {
      type = types.listOf types.str;
      default = [ ];
      description = "Host files for destination resolution; empty uses OpenSSH defaults.";
    };
    package = mkOption {
      type = types.package;
      description = "The skagent package.";
    };

    pinentry.package = lib.mkPackageOption pkgs "pinentry-qt" {
      extraDescription = ''
        Setting it makes this pinentry ask for PINs instead of skagent's
        popup; so does `popup.enable = false`, with pinentry-qt. It runs
        without a terminal, so it must be a graphical one, e.g.
        `pkgs.pinentry-gnome3` on GNOME.
      '';
    };

    popup = {
      enable = mkOption {
        type = types.bool;
        default = cfg.askpass == null && !pinentryChosen;
        defaultText = lib.literalMD "`true`, unless `askpass` or `pinentry.package` is set";
        example = false;
        description = ''
          Whether to use skagent's own popup (`skagent-pinentry`): PIN, touch
          and result of a request in one window, instead of pinentry and the
          touch notification. An overlay that takes the keyboard on Wayland
          compositors with layer shell (sway, Hyprland, niri, KDE), an
          ordinary window elsewhere.

          On unless the configuration names another prompt: with `askpass` or
          `pinentry.package` set, that one asks.
        '';
      };
      package = mkOption {
        type = types.package;
        description = "The skagent-pinentry package.";
      };
      renderer = mkOption {
        type = types.enum [
          "auto"
          "gpu"
          "cpu"
        ];
        default = "auto";
        description = ''
          What the popup draws with. `auto`: a GPU if one takes the window,
          the one your compositor draws on first, else the CPU, like any
          program with a window. `gpu`: a GPU, never the CPU; without a GPU
          that takes the window the popup doesn't show and the request
          fails. `cpu`: Mesa's software renderer (lavapipe), never a GPU,
          and no GPU driver is loaded. On a laptop with two GPUs, `auto` and
          `gpu` wake the one that sleeps for every prompt, as any program
          does when it starts; `cpu` doesn't.
        '';
      };
      appearance = mkOption {
        type = types.enum [
          "system"
          "light"
          "dark"
        ];
        default = "system";
        description = "Light, dark, or whichever the desktop prefers.";
      };
      font = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "IBM Plex Sans";
        description = ''
          Font family for text. Unset, or not installed: the bundled Inter.
        '';
      };
      monospaceFont = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "Iosevka";
        description = ''
          Font family for commands and fingerprints. Unset, or not
          installed: the bundled JetBrains Mono.
        '';
      };
      fontFeatures = mkOption {
        type = features;
        default = { };
        example = {
          cv11 = true;
          ss01 = 1;
        };
        description = "OpenType features of `font`.";
      };
      monospaceFontFeatures = mkOption {
        type = features;
        default = { };
        example = {
          zero = true;
        };
        description = "OpenType features of `monospaceFont`.";
      };
      scale = mkOption {
        type = types.nullOr (types.numbers.between 0.5 3);
        default = null;
        example = 1.25;
        description = ''
          Size of the whole popup, text included; 1 is the design's.
        '';
      };
      detailsKey = mkOption {
        type = types.enum [
          "alt"
          "control"
          "super"
          "none"
        ];
        default = "alt";
        description = ''
          The key that opens the popup's Details (who asks, the whole
          command, the security key), pressed and let go on its own. `none`:
          only a click on Details opens them. Pick another one if your
          window manager takes Alt for itself.
        '';
      };
      light = colorsOption "light";
      dark = colorsOption "dark";
      sounds = {
        default = mkOption {
          type = types.nullOr types.path;
          default = null;
          example = lib.literalExpression ''"''${pkgs.sound-theme-freedesktop}/share/sounds/freedesktop/stereo/message.oga"'';
          description = ''
            Played when the popup asks for something, once per request, and
            when a request fails: whatever has no sound of its own below.
            Unset, like all of them: silence. A sound is only heard for a
            popup that is on the screen.
          '';
        };
        pin = soundOption "When the popup asks for the PIN.";
        touch = soundOption "When it asks for a touch, with the PIN cached.";
        plugIn = soundOption "When it asks for a security key to be plugged in.";
        failed = soundOption "When a request failed, or nobody touched the key in time.";
        remote = soundOption ''
          For requests from another machine (a forwarded agent), and those
          nothing vouches for, instead of `pin`, `touch`, `plugIn` and the
          keys' own `sound`. Unset: `default`, never the key's.
        '';
        player = mkOption {
          type = types.nonEmptyListOf types.str;
          default = [
            (lib.getExe' pkgs.pipewire "pw-play")
            "--media-role"
            "Notification"
          ];
          defaultText = lib.literalExpression ''
            [ (lib.getExe' pkgs.pipewire "pw-play") "--media-role" "Notification" ]
          '';
          example = lib.literalExpression ''[ (lib.getExe' pkgs.pulseaudio "paplay") ]'';
          description = ''
            What plays the sounds: a program and its arguments, which gets
            the file as the last one. It is ended after 10 seconds.
          '';
        };
      };
    };

    askpass = mkOption {
      type = types.nullOr types.path;
      default = null;
      example = lib.literalExpression ''"''${pkgs.lxqt.lxqt-openssh-askpass}/bin/lxqt-openssh-askpass"'';
      description = ''
        Ask for PINs with this askpass program instead of the popup or
        pinentry, like OpenSSH's {env}`SSH_ASKPASS`.
      '';
    };

    cache.lifetime = mkOption {
      type = duration;
      default = "8h";
      example = "2h";
      description = ''
        How long a PIN stays cached after it was entered (`90s`, `30m`,
        `8h`). Using it doesn't extend it. `0` disables caching.
      '';
    };

    cache.idle = mkOption {
      type = types.nullOr duration;
      default = null;
      example = "30m";
      description = "Also drop a cached PIN that wasn't used for this long; `0` means no idle timeout.";
    };

    cache.rules = mkOption {
      type = types.listOf (
        types.submodule {
          options = {
            application = mkOption {
              type = types.nullOr types.str;
              default = null;
              example = "ssh:personal";
              description = "Keys created with this application (`ssh-keygen -O application=`).";
            };
            fingerprint = mkOption {
              type = types.nullOr types.str;
              default = null;
              example = "SHA256:...";
              description = "The key with this fingerprint, as `ssh-add -l` shows it.";
            };
            lifetime = mkOption {
              type = types.nullOr duration;
              default = null;
              description = "PIN lifetime for these keys; `0` never caches their PIN.";
            };
            idle = mkOption {
              type = types.nullOr duration;
              default = null;
              description = "Idle timeout for these keys; `0` switches it off.";
            };
          };
        }
      );
      default = [ ];
      example = [
        {
          application = "ssh:personal";
          lifetime = "1h";
          idle = "15m";
        }
      ];
      description = ''
        Cache the PINs of some keys differently. Each rule names keys by
        `application` or `fingerprint` and overrides `lifetime` and/or
        `idle`; the first rule matching a key wins.
      '';
    };

    keys = mkOption {
      type = types.attrsOf (
        types.submodule {
          options = {
            emoji = mkOption {
              type = types.nullOr types.str;
              default = null;
              example = "🦊";
              description = "Shown for the key in skagent's popup.";
            };
            label = mkOption {
              type = types.nullOr types.str;
              default = null;
              example = "github-work";
              description = "Shown instead of the key's comment in prompts and logs.";
            };
            sound = mkOption {
              type = types.nullOr types.path;
              default = null;
              example = "/home/alice/sounds/fox.oga";
              description = ''
                What the popup sounds like when this machine asks for the
                key, instead of `popup.sounds`' `pin`, `touch` and `plugIn`.
                Requests from other machines never sound like it.
              '';
            };
            touchLogins = mkOption {
              type = types.nullOr (
                types.enum [
                  "always"
                  "batch"
                  "local"
                ]
              );
              default = null;
              example = "local";
              description = ''
                Where logins with the key go without a touch. `always`:
                nowhere, every login takes a touch. `batch`: in a `skagent
                batch`, after the first login of its command, whose prompt
                says so. `local`: requests from this machine, once you
                granted it: the PIN prompt or the popup says so, or with the
                PIN cached skagent asks you to confirm, and the grant ends
                with the PIN. Unset: what the key says (`ssh-keygen -O
                no-touch-required` means `local`, a derived key its policy).
                For `verify-required` sk keys, and for derived keys within
                their policy (`touch`: `always` or `batch`; `unlocked`:
                `local`).
              '';
            };
            touchSignatures = mkOption {
              type = types.nullOr (
                types.enum [
                  "always"
                  "batch"
                  "local"
                ]
              );
              default = null;
              example = "local";
              description = ''
                Like `touchLogins`, for signatures of data: git commits and
                tags, `ssh-keygen -Y sign`. `ssh-keygen -Y verify` doesn't check
                whether a signature was touched for, so unset means `always`.
              '';
            };
            forwarded = mkOption {
              type = types.nullOr (
                types.enum [
                  "touch"
                  "refuse"
                  "allow"
                ]
              );
              default = null;
              example = "refuse";
              description = ''
                What requests through a forwarded agent get: a touch (unset),
                refused, or `allow`: the same as a local request, if your
                grant says so too. A connection whose session binding failed
                gets a touch for `allow`.
              '';
            };
            derived = mkOption {
              type = types.nullOr types.str;
              default = null;
              example = "ssh-ed25519 AAAAC3Nz… skagent:v1:portable:touch:3f9c… work laptop";
              description = ''
                For an SSH key derived from a security key: its public key
                line, as `skagent ssh new` printed it, under the key's
                fingerprint. `skagent load` adds the key on a machine that
                doesn't know it, from the security key that holds it, and its
                first use checks that it does.
              '';
            };
            securityKey = mkOption {
              type = types.nullOr types.str;
              default = null;
              example = "12345678";
              description = ''
                For a derived key: the security key that holds it, by its
                serial or by skagent's pairing with it (`pairing-…`), as
                `securityKeys` names them. `skagent load` adds the key from
                that one only. Unset: from any security key that holds
                skagent's credential for derived keys.
              '';
            };
            destinations = mkOption {
              type = types.nullOr (types.listOf types.str);
              default = null;
              example = [
                "github.com"
                "jump>alice@build.internal"
              ];
              description = ''
                For a derived key: where it may be used, as `ssh-add -h`
                takes them (`host`, `user@host`, `jump>host`). The host keys
                come from the `known_hosts` files when the agent starts. A
                key with destinations signs only logins into a session ssh
                bound to one of them: no signed data, as with `ssh-add -h`.
                Unset: anywhere.
              '';
            };
          };
        }
      );
      default = { };
      example = lib.literalExpression ''
        {
          "SHA256:4NU8jDPeifwDQZBds3tPVzsluIgQ6CTN6zoxKMzxIkQ" = {
            emoji = "🦊";
            label = "github-work";
          };
        }
      '';
      description = ''
        How SSH keys are shown, and when they sign without a touch, by their
        fingerprint as `ssh-add -l` shows it.
      '';
    };

    securityKeys = mkOption {
      type = types.attrsOf (
        types.submodule {
          options = {
            name = mkOption {
              type = types.nullOr types.str;
              default = null;
              example = "Desk 5C NFC";
              description = "The security key's name.";
            };
            emoji = mkOption {
              type = types.nullOr types.str;
              default = null;
              example = "🦊";
              description = "The security key's picture in skagent's popup.";
            };
          };
        }
      );
      default = { };
      example = {
        "12345678" = {
          name = "Desk 5C NFC";
          emoji = "🦊";
        };
        "pairing-9f86d081884c7d65" = {
          name = "Travel key";
          emoji = "🐸";
        };
      };
      description = ''
        Names and emoji for security keys: a YubiKey by its serial number
        (`ykman list --serials`), any security key by skagent's pairing with
        it (`pairing-…`, as the agent logs it when it pairs). Each needs at
        least one of them.
      '';
    };

    secretMemory = mkOption {
      type = types.enum [
        "locked"
        "memfd-secret"
      ];
      default = "locked";
      description = ''
        Where cached PINs live. `memfd-secret` uses {manpage}`memfd_secret(2)`
        memory, also removed from the kernel's direct map; the system can't
        hibernate while the agent holds any.
      '';
    };

    touchNotification = mkOption {
      type = types.bool;
      default = true;
      description = "Show a desktop notification while a security key waits for a touch.";
    };

    pairing = mkOption {
      type = types.bool;
      default = true;
      description = ''
        Pair with each security key on first use: one more touch, once per
        key, after which skagent checks the key's pairing before a PIN goes
        there, so a device claiming to be it gets none. Pairings made before
        are checked either way.
      '';
    };

    plugInTimeout = mkOption {
      type = duration;
      default = "2m";
      example = "30s";
      description = ''
        How long a request waits for its security key to be plugged in,
        asking for it by name once skagent knows which YubiKey holds the key.
        `0` fails right away.
      '';
    };

    loadAtLogin = lib.mkEnableOption ''
      loading the resident SSH keys of a plugged-in security key when the
      graphical session starts (`skagent load`, one PIN prompt). Needs a
      session that starts {file}`graphical-session.target`
    '';

    age.enable = mkOption {
      type = types.bool;
      default = true;
      description = ''
        Enable age discovery and operations on the local control socket.
        SSH management remains available either way: `skagent age` creates and
        lists identities on security keys, and `age-plugin-skagent` (in the
        same package) decrypts age files with them. The socket answers these
        two programs only.
      '';
    };

    batch.lifetime = mkOption {
      type = duration;
      default = "10m";
      example = "2m";
      description = ''
        The longest a batch of decryptions and SSH signatures lasts (`skagent batch -- command`).
        After one PIN and one touch, the key of an age identity stays in the
        agent's memory for the command's further files, until the command is
        done or this time is up. `0` turns batches off.
      '';
    };

    age.forwarding = mkOption {
      type = types.bool;
      default = false;
      description = ''
        Decrypt age files for other machines too, through a forwarded agent
        (`ssh -A`). Each file takes a touch on this machine, and the prompt
        names the host by its host key. What it can't say is which file the
        host wants opened.
      '';
    };

    setSshAuthSock = mkOption {
      type = types.bool;
      default = true;
      description = ''
        Point {env}`SSH_AUTH_SOCK` at skagent in shells, systemd and D-Bus
        activation, unless it comes from agent forwarding. Switch it off to
        use skagent only for some hosts, with `IdentityAgent
        ~/.../skagent/default/ssh.sock` in {file}`ssh_config`.
      '';
    };

    extraArgs = mkOption {
      type = types.listOf types.str;
      default = [ ];
      example = [
        "--log"
        "skagent=debug"
      ];
      description = "Further arguments for `skagent serve`.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      (lib.hm.assertions.assertPlatform "services.skagent" pkgs lib.platforms.linux)
      {
        assertion = !(cfg.popup.enable && cfg.askpass != null);
        message = "services.skagent: popup.enable and askpass exclude each other.";
      }
      {
        assertion = cfg.age.enable || !cfg.age.forwarding;
        message = "services.skagent: age.forwarding needs age.enable.";
      }
    ]
    ++ lib.concatMap (policy: [
      {
        assertion = lib.length (selectors policy) == 1;
        message = "services.skagent.cache.rules: each rule needs exactly one of application and fingerprint.";
      }
      {
        assertion = policy.lifetime != null || policy.idle != null;
        message = "services.skagent.cache.rules: each rule needs lifetime and/or idle.";
      }
    ]) cfg.cache.rules
    ++ map (fingerprint: {
      assertion = builtins.match "SHA256:[A-Za-z0-9+/]{43}" fingerprint != null;
      message = "services.skagent.keys: \"${fingerprint}\" is not a SHA256:… fingerprint as `ssh-add -l` shows it.";
    }) (lib.attrNames cfg.keys)
    ++ map (id: {
      assertion = builtins.match "[0-9]+|pairing-[0-9a-f]{16}" id != null;
      message = "services.skagent.securityKeys: \"${id}\" is neither a YubiKey's serial number nor a pairing (`pairing-` and 16 hex digits, as skagent's log names it).";
    }) (lib.attrNames cfg.securityKeys);

    # `skagent load`, `skagent forget` and `skagent check-config` in shells,
    # and `skagent-pinentry --preview` to try a style.
    home.packages = [ cfg.package ] ++ lib.optional cfg.popup.enable cfg.popup.package;

    # The file `serve` gets, also where `check-config` and the preview look.
    xdg.configFile."skagent/config.toml".source = configFile;

    home.sessionVariables.SKAGENT_INSTANCE = cfg.instance;
    systemd.user.sessionVariables.SKAGENT_INSTANCE = cfg.instance;
    sshAuthSock = lib.mkIf cfg.setSshAuthSock {
      enable = true;
      initialization = {
        bash = ''export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/${socketName}"'';
        fish = ''set -x SSH_AUTH_SOCK "$XDG_RUNTIME_DIR/${socketName}"'';
        nushell = ''$env.SSH_AUTH_SOCK = $"($env.XDG_RUNTIME_DIR)/${socketName}"'';
      };
      systemd.socketProviderUnit = "skagent.socket";
    };

    systemd.user.sockets.skagent = {
      Unit.Description = "skagent socket (ssh-agent for FIDO2 security keys)";
      Socket = {
        ListenStream = "%t/${socketName}";
        FileDescriptorName = "ssh";
        SocketMode = "0600";
        DirectoryMode = "0700";
        Service = "skagent.service";
      };
      Install.WantedBy = [ "sockets.target" ];
    };

    # Passed to the same agent, under the name it knows it by. Either socket's
    # first client starts the agent, with both.
    systemd.user.sockets.skagent-control = {
      Unit.Description = "skagent local control socket";
      Socket = {
        ListenStream = "%t/${controlSocketName}";
        FileDescriptorName = "control";
        SocketMode = "0600";
        DirectoryMode = "0700";
        Service = "skagent.service";
      };
      Install.WantedBy = [ "sockets.target" ];
    };

    systemd.user.services.skagent = {
      Unit = {
        Description = "skagent: ssh-agent for FIDO2 security keys";
        Requires = sockets;
        After = sockets;
        # Logging out drops the PINs. The sockets remain usable headless.
        PartOf = [ "graphical-session.target" ];
      };
      Service = {
        Type = "simple";
        ExecStart = "${exe} ${execArgs serveArgs}";
        # Seccomp-based restrictions that work in a user manager and that the
        # prompts it spawns (graphical pinentries, askpass) don't need either:
        # no privilege gain through setuid binaries, no setuid/setgid files,
        # no realtime scheduling, no personality changes, native syscalls
        # only. The agent itself also disables core dumps and ptrace.
        NoNewPrivileges = true;
        RestrictSUIDSGID = true;
        RestrictRealtime = true;
        LockPersonality = true;
        SystemCallArchitectures = "native";
        UMask = "0077";
      };
    };

    # A client between sessions can activate an agent with the old display.
    # Refresh only a running service after the compositor imports its environment.
    # Order the load after this oneshot, not the agent itself: try-restart waits
    # for the agent, and must not wait on its own unit.
    systemd.user.services.skagent-refresh = {
      Unit = {
        Description = "Refresh skagent's graphical session environment";
        After = [ "graphical-session.target" ];
        PartOf = [ "graphical-session.target" ];
      };
      Service = {
        Type = "oneshot";
        ExecStart = "${pkgs.systemd}/bin/systemctl --user try-restart skagent.service";
      };
      Install.WantedBy = [ "graphical-session.target" ];
    };

    systemd.user.services.skagent-load = lib.mkIf cfg.loadAtLogin {
      Unit = {
        Description = "Load the resident SSH keys of a security key into skagent";
        Requires = [
          "skagent-control.socket"
          "skagent-refresh.service"
        ];
        After = [
          "skagent-refresh.service"
          "skagent-control.socket"
          "graphical-session.target"
        ];
        PartOf = [ "graphical-session.target" ];
      };
      Service = {
        Type = "oneshot";
        # Logging in without a security key plugged in is no failure.
        ExecStart = "${exe} load --instance ${cfg.instance} --if-connected";
        # Touch selection (several keys), the PIN prompt and waiting for a
        # busy agent each have their own, shorter limits.
        TimeoutStartSec = "5min";
      };
      Install.WantedBy = [ "graphical-session.target" ];
    };
  };
}
