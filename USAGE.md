# Using skagent

[Choosing keys](README.md#-choosing-an-ssh-key) · [Installation](#-installation) · [Usage](#-usage) · [Migration](#migrate-one-service-at-a-time) · [Security](README.md#-security) · [Reference](docs/reference.md) · [Recovery](docs/reference.md#recovery-checklist)

## 📦 Installation

skagent requires kernel version 5.11 or newer. The recommended way to install is via nix and home-manager which
creates a socket activated systemd user service and does the necessary environment setup. You can also install
it manually of course.

### home-manager

1. Add skagent as an input to your flake
   ```nix
   inputs.skagent.url = "github:oddlama/skagent";
   ```
2. Import the home-manager module and enable it
   ```nix
   { inputs, ... }:
   {
     imports = [ inputs.skagent.homeModules.default ];
     services.skagent = {
       enable = true;
       loadAtLogin = true; # runs `skagent load` when your graphical session starts
       cache.rules = [ { application = "ssh:personal"; lifetime = "1h"; } ];
       batch.lifetime = "5m"; # default: 10m, see age below
     };
   }
   ```

<details>
<summary>Using skagent only for some hosts</summary>

Set `services.skagent.setSshAuthSock = false` and tell ssh which hosts should
use skagent:

```ssh-config
# ~/.ssh/config
Host github.com
  IdentityAgent ${XDG_RUNTIME_DIR}/skagent/default/ssh.sock
```

</details>

### Without home-manager

```sh
nix shell github:oddlama/skagent # a shell with skagent
nix build github:oddlama/skagent#pinentry # the popup, in result/bin/skagent-pinentry
```

Without nix, `cargo install --locked --git https://github.com/oddlama/skagent skagent`
builds the agent (Rust 1.94 or newer). Install the development files for
libfido2 (tested with 1.17.x), OpenSSL and tpm2-tss, plus pkg-config and
libclang. The TPM library is required to build; TPM **hardware** is needed
only for per-host keys. The separate popup workspace requires Rust 1.100.
Without it, leave out `--popup` below to use pinentry from your PATH.

```sh
skagent serve --popup result/bin/skagent-pinentry
# In another terminal:
export SSH_AUTH_SOCK=$XDG_RUNTIME_DIR/skagent/default/ssh.sock
skagent load # loads the resident keys of your security key, asks for the PIN once
ssh -T git@github.com # just touch the key, no PIN prompt
skagent forget # drops all cached PINs and keeps the keys
```

Systemd passes two named sockets, `ssh` and `control`. They are both
required even with `age.enable = false`. Choose another instance with
`--instance NAME` or `SKAGENT_INSTANCE`; set `SSH_AUTH_SOCK` for OpenSSH
separately. [Paths, units and precedence](docs/reference.md#instance-and-endpoints).

## 🧭 Usage

### Making a key, step by step

`skagent new` asks what to make. For SSH, choose where the private key
will be used. The first option derives a key and signs on this machine;
the second [keeps the key and signs on the security key](#hardware-backed-ssh-keys).
The third creates an [age identity](#age).

```console
$ skagent new
┌  skagent new
│
◆  What do you want to make?
│  ● An SSH key derived and used on this machine (Ed25519 or post-quantum)
│  ○ A hardware-backed SSH key that signs on the security key
│  ○ An age identity
└
```

Only derived keys have unlock, machine and algorithm choices:

```console
├  By default, unlocking skips touches only for SSH logins from this machine.
│  The unlock ends on screen lock, sleep or timeout.
│
◆  When should it ask for a touch?
│  ● For every login or signature, except in an approved batch
│  ○ Once to unlock logins while the security key stays plugged in
│  ○ Once to unlock logins even after you unplug the security key
└
```

**Portable doesn't mean discoverable.** Your security key holds a shared
credential, not the random ID of each derived key. Save the complete public
line as `key.pub`, including its `skagent:` comment. On another machine,
use the same security key and `skagent ssh recover "$(cat key.pub)"`.

With read/write access to `/dev/tpmrm0`, the wizard also offers
[per-host keys](#a-key-for-this-machine) that need this machine's TPM.
If skagent can verify Secure Boot is on, you can also require the current
Secure Boot measurements. Run `skagent ssh check-host` to check both.

The wizard ends with the key's line for `authorized_keys` (or the identity's
recipient), where it goes and how to try it, and the command that makes the
same without questions, for scripts and next time. Your first derived SSH key
creates the credential such keys come from on the security key; after that,
a security key without it is named and you're asked before it gets one.
Escape or Ctrl-C at a question makes nothing.

### Hardware-backed SSH keys

```sh
skagent ssh new --type ed25519-sk --application ssh:work > work.pub
```

This creates the same kind of key as `ssh-keygen -t ed25519-sk -O resident
-O verify-required -O application=ssh:work`. The security key generates and
stores the private key in a resident slot. The agent asks for the PIN and
the device needs a touch. If several devices are connected, touch the one
you want first. Pairing may ask for an extra touch.

Choose an unused name on the device. The default is `ssh:`. If a credential
already uses that application, skagent refuses to replace it. The name is
public and stored on the device. Use `--application` rather than `--comment`.

The agent loads the new key immediately. **Only the public line** goes to
stdout. Register it with your service; in `authorized_keys`, prefix the line
with `verify-required` to have sshd enforce user verification. Signing happens
on the device, with a touch per signature by default. There is no host-side
unlock, TPM binding or recovery descriptor.

Use `skagent load` on another machine or after an interrupted enrollment.
`ssh-add -L` lists the loaded public keys. skagent writes no private-key stub;
if you need one for stock OpenSSH, run `ssh-keygen -K` in an empty directory.
Losing or resetting the device loses the private key. Keep another way in.

### Loading keys

`skagent load` loads the resident `ed25519-sk` keys (those with an `ssh:`
application) from a connected security key. It asks for the PIN once and caches
it for these keys. With several security keys connected, touch the one to load.

- **No stub files** are written, and the PIN never crosses the agent socket.
- **Names:** the SSH comment isn't stored on the security key, so loaded keys
  are named after their application and user name. You can
  [give them labels](#naming-keys).
- **`--if-connected`** does nothing when no security key is plugged in.
  `loadAtLogin` uses it, so logging in without your key is fine.
- **`ssh-add -K` and `ssh-add <stub>`** work too. skagent only accepts
  `ed25519-sk` keys, and refuses `ssh-add -c`: a touch confirms every
  signature, and where a key may sign without one, you agreed to that in a
  prompt of its own ([below](#keys-that-sign-without-a-touch)).
- **Keys are remembered** across logouts and restarts, until `ssh-add -d` or
  `ssh-add -D`. Nothing secret is stored, only public keys and what a stub file
  holds, in `~/.local/state/skagent/default/keys.toml`. Keys added with a lifetime
  (`ssh-add -t`), with destinations (`ssh-add -h`) or through a forwarded agent
  aren't remembered.

### Migrate one service at a time

1. Check what the service actually accepts. `ssh -Q key` only tells you what
   your local client supports. Your login key, the server's host key and the
   key exchange algorithm are three separate choices.
2. Keep a working session open. Save the new public line as `laptop.pub`. For
   a derived key, keep a trusted copy off-host, including the `skagent:` comment.
   Install just that line through the service's key settings or append it to
   `authorized_keys` through your existing login. Some versions of `ssh-copy-id`
   require a matching private file, which derived keys don't have. Don't install
   the whole output of `ssh-add -L`.
3. In another terminal, try a new connection without reusing a session or
   falling back to a password. Substitute your key type and host. Check that
   the fingerprint on the `Server accepts key` line matches `ssh-keygen`:

   ```sh
   ssh-keygen -lf laptop.pub
   ssh -v -S none -o IdentityAgent="$SSH_AUTH_SOCK" -o IdentitiesOnly=yes \
     -o PreferredAuthentications=publickey \
     -o PubkeyAcceptedAlgorithms=ssh-mldsa44-ed25519 -i laptop.pub user@host
   ```

4. Test Git and service-specific paths separately. Test another way in with
   equivalent restrictions, independent of both the first security key and
   the TPM. See the [recovery checklist](docs/reference.md#recovery-checklist).
5. Retire the old authorization **at the service**, then verify both that
   the old login fails and that the new one still works. A weaker key that's
   still authorized is still a way in. `ssh-add -d` and `skagent forget`
   don't revoke remote access.

### What the agent holds

`skagent status` shows the keys the agent holds, under the security keys that
hold them:

```console
$ skagent status
🦊 Desk 5C NFC:
            Status: ● plugged in
             Model: YubiKey 5C NFC
            Serial: 41 183 222
           Pairing: pairing-52f213b3d3495e3d

  🐙 github-work:
       Fingerprint: SHA256:4NU8jDPeifwDQZBds3tPVzsluIgQ6CTN6zoxKMzxIkQ
               PIN: ✓ cached for 12 min

  age identity:
    Recipient hash: 9f86d081884c7d65b2f0a1c3e4d5f607
               PIN: ✓ cached for 12 min

🐸 Travel key:
            Status: ○ not plugged in
           Pairing: pairing-9f86d081884c7d65

  🛰️ deploy-prod:
       Fingerprint: SHA256:Zx6RsvKWz3HmC1Kcn+eGqvPG2Zf3M2JfXw5Yk8kq2aA
               PIN: not cached
          Lifetime: removed in 2 h 10 min
          Only for: jump

Not on a known security key yet:
                    skagent learns which one when a key is first used

  🔑 backup:
       Fingerprint: SHA256:fIJKnM9IHXDog3tJaMK5ISqcH8d55Z88XlNijDHelsI
               PIN: not cached
```

- **Security keys:** plugged in or holding a key, each with its serial and
  skagent's pairing with it, which is what
  [`[security-keys.…]`](#naming-keys) takes.
- **Keys:** whether their PIN is cached and for how long, when a key added
  with a lifetime is removed, and where a key added with destinations may be
  used (as `ssh-add -h` took it).
- **Laid out like systemd's status commands:** a section per security key,
  the labels lined up, a green dot for one plugged in and a green tick for
  a cached PIN, dimmed what's idle, no colour off a terminal or with
  `NO_COLOR`.
- **One fact a line,** nothing cut short. Only an age identity's recipient,
  about 2000 characters, is shown by its hash, the one
  `skagent age identity --short` names it by. **`--all`** shows the
  recipients in full.
- **`--json`** prints [a checked snapshot](crates/skagent/tests/data/status.json)
  with times in Unix seconds. Check each key's grant or unlock separately
  from its PIN. `batches` reports current usage without command lines.
  `capacity` counts both active and removed derived keys against 256;
  removing a key frees listing space, not a recovery slot.
- **Only the local command line** can request status, on the control socket.
  A forwarded or locked agent cannot supply it.

### PIN caching

skagent caches each PIN for 8 hours, and using it doesn't extend that. A cached
PIN only ever goes to the security key it was entered for: after a replug, or
a wrong PIN on that key in the meantime, skagent asks again.

| `skagent serve` | home-manager | Default | Description |
| --- | --- | --- | --- |
| `--pin-lifetime 2h` | `cache.lifetime` | `8h` | How long a PIN stays cached. `0` disables caching. |
| `--pin-idle 30m` | `cache.idle` | off | Also drop a PIN that wasn't used for this long. |
| `--pin-policy RULE` | `cache.rules` | | Lifetime and idle timeout for some keys, see below. |
| `--popup PATH` | `popup.enable` | home-manager: on | Ask in skagent's own [popup](#the-popup). |
| `--pinentry PATH` | `pinentry.package` | `pinentry`, home-manager: `pinentry-qt` | Ask with this pinentry program instead. |
| `--askpass PATH` | `askpass` | | Ask with an askpass program instead. |
| `--no-touch-notification` | `touchNotification` | | No notification while a key waits for a touch. |
| `--plug-in-timeout 30s` | `plugInTimeout` | `2m` | How long a request waits for its security key to be plugged in. `0` fails right away. |
| `--no-pairing` | `pairing` | on | Don't [pair](#pairing) with security keys on first use. |
| `--secret-memory memfd-secret` | `secretMemory` | `locked` | Keep PINs in `memfd_secret(2)` memory, which is also removed from the kernel's direct map. The system can't hibernate while skagent holds any. |

A policy rule selects keys by `application` or by `fingerprint` (as
`ssh-add -l` shows it) and sets `lifetime` and/or `idle`. The first matching
rule wins:

```sh
skagent serve \
  --pin-policy application=ssh:personal,lifetime=1h,idle=15m \
  --pin-policy fingerprint=SHA256:...,lifetime=0 # never cache the PIN of this key
```

### When skagent forgets your PIN

skagent drops cached PINs when:

- your session locks through logind (`loginctl lock-session`, or a locker that sets `LockedHint` like GNOME's)
- the machine is about to suspend or hibernate
- you run `skagent forget`, `ssh-add -D` or `ssh-add -d`, or lock the agent with `ssh-add -x`
- the lifetime of a key added with `ssh-add -t` ends
- a security key is unplugged (within 15 seconds)
- the agent stops

A screen locker that doesn't go through logind should run `skagent forget`
itself, for example `swayidle lock 'skagent forget; swaylock'`. Without logind,
skagent still signs but doesn't cache PINs at all.

Forgetting also cancels whatever is still running: an open PIN prompt closes,
and a key that waits for a touch stops blinking. Ctrl-C on `ssh` cancels just
that one request and keeps the PIN.

### Keys that sign without a touch

A key made with `ssh-keygen -t ed25519-sk -O verify-required -O no-touch-required` logs in
without a touch once you agreed to it:

- the PIN prompt says "…, and then sign logins without a touch until the PIN
  is forgotten", and typing the PIN agrees; in [the popup](#the-popup) a
  card under it says "Then no touch for logins", until when;
- with the PIN already cached, skagent asks first (pinentry's or askpass's
  confirmation), and that login takes a touch; in the popup the touch's
  card says it, and the touch agrees.

From then on its logins from this machine go through without a touch or a
prompt (the popup doesn't open), until skagent
[forgets the PIN](#when-skagent-forgets-your-pin). A standing notification
counts what it signed and has a Stop button, which ends it and keeps the
PIN. The
private key stays on the security key, and sshd only accepts such a signature
with `no-touch-required` in `authorized_keys`. Meanwhile, anything running as
you can log in with that key without you doing anything: agree to it only
where that is what you want.

The agreement lives with the cached PIN, so it needs PIN caching: with
`--pin-lifetime 0`, or while skagent can't watch for lock and sleep, every
signature takes a touch, and no prompt offers anything else.

`ssh-add` with the key's stub file tells skagent about `no-touch-required`.
`skagent load` finds the key on the security key, which doesn't know the
flag: a loaded key wants a touch unless its configuration says
`touch-logins = "local"`.

Still touched for: signed data (git commits, `ssh-keygen -Y sign`, whose
verification doesn't check for a touch), requests through a forwarded agent,
anything skagent can't tell, and keys without `verify-required`. Saying no
ends the request.

Per key, by fingerprint:

```nix
services.skagent.keys."SHA256:4NU8jDPeifwDQZBds3tPVzsluIgQ6CTN6zoxKMzxIkQ" = {
  touchLogins = "local"; # logins without a touch once you agreed; "always": a touch every time
  touchSignatures = "local"; # signatures of data too: git, ssh-keygen -Y sign
  forwarded = "refuse"; # "touch" (default), "refuse", or "allow": like a local request
};
```

In `config.toml` these are `touch-logins`, `touch-signatures` and
`forwarded`. Their values say where the touch is waived: `"local"` means no
touch for requests from this machine, not a touch for them. `"batch"` is in
between: logins go without a touch only for the command of a
[`skagent batch`](#many-logins-with-one-touch), after its first one with the
key.

### Naming keys

Give your SSH keys a label and an emoji, and your security keys a name and an
emoji. Labels replace the key's comment in prompts and logs, which helps with
loaded keys called `ssh:work openssh`. Emoji and security key names show up in
the popup. A YubiKey without a name is called by its model and serial number
(`YubiKey 5C NFC`, `41 183 222`), a security key of another make by what it
calls itself (`Nitrokey 3`).

A YubiKey is named by its serial. Any security key, YubiKey or not, can also
be named by skagent's pairing with it: [`skagent status`](#what-the-agent-holds)
shows its name, and the agent logs it
(`pairing=pairing-9f86d081884c7d65`) when it pairs with the key, on the first
signature with a typed PIN, and when it finds the pairing there on another
machine.

```nix
services.skagent = {
  keys."SHA256:4NU8jDPeifwDQZBds3tPVzsluIgQ6CTN6zoxKMzxIkQ" = { # as `ssh-add -l` shows it
    emoji = "🐙";
    label = "github-work";
  };
  securityKeys."12345678" = { # serial, as `ykman list --serials` shows it
    name = "Desk 5C NFC";
    emoji = "🦊";
  };
  securityKeys."pairing-9f86d081884c7d65" = { # as skagent's log names the pairing
    name = "Travel key";
    emoji = "🐸";
  };
};
```

<details>
<summary>Without home-manager</summary>

The same goes in `~/.config/skagent/config.toml`, or in another file passed
with `--config`. Unknown settings stop startup except in `[popup]`, where
skagent warns and skips them. `skagent check-config` rejects both.

```toml
[keys."SHA256:4NU8jDPeifwDQZBds3tPVzsluIgQ6CTN6zoxKMzxIkQ"]
emoji = "🐙"
label = "github-work"

[security-keys.12345678]
name = "Desk 5C NFC"
emoji = "🦊"

[security-keys.pairing-9f86d081884c7d65]
name = "Travel key"
emoji = "🐸"
```

</details>

### The popup

skagent's own popup, pictured in the [README](README.md), is one window that
takes you from the PIN to the touch to the result, and tells you what went
wrong if something does. The home-manager module uses it unless you set
`pinentry.package`, `askpass` or `popup.enable = false`. `skagent serve` on its
own takes it with `--popup PATH`.

The popup does not expose its text or controls to screen readers. Use an
accessible pinentry instead (`--pinentry PATH`, or `pinentry.package` in
Home Manager). In the popup, Tab and Shift-Tab move between controls,
including the copy buttons; Enter activates the selected control. In Details,
use Page Up, Page Down, Home and End to scroll without a mouse.

- **It answers three questions, always in the same places:** what is asked
  ("Log in as git to **github.com**"), who asked (the command you ran,
  `git push origin main`, wrappers like `timeout 40` and the directory
  dimmed in front), and what you do (the PIN field, the touch, plug in).
  Press Alt on its own, or click Details, for the rest: whether the host is
  known, the whole command, the repository, the security key's serial.
- **A host your `known_hosts` doesn't name** is "an unknown host" in amber,
  and its host key's whole fingerprint is on a card under the popup, to
  compare and to copy.
- **What agreeing also does is on a card under it:** that the next logins
  go without a touch and until when, that a key stays unlocked, that a
  batch signs or decrypts what its command asks for. The PIN or the touch
  on that screen agrees to it, Esc refuses both. Failures that need you to
  do something stay until you close them, with a card that says what.
- **A key's kind is marked after its name:** PQ for a post-quantum key, a
  computer for a key bound to this machine; Details spell them out.
- **On Wayland** compositors with layer shell (sway, Hyprland, niri, KDE) it
  appears on top of everything and takes the keyboard. Elsewhere it's an
  ordinary window.
- **It draws on a GPU if there is one,** the one your compositor draws on
  first, and on the CPU if there isn't, like any program with a window.
- **You can pin that down** with `services.skagent.popup.renderer`
  (`renderer` under `[popup]`): `"gpu"` never draws on the CPU, so without
  a GPU that takes the window the request fails, and `"cpu"` never draws on
  a GPU.
- **`"cpu"` loads no GPU driver.** On a laptop with two GPUs, a program
  that opens a window wakes the one that sleeps, and the popup opens one
  for every prompt; on the CPU it doesn't. It then draws with Mesa's
  software Vulkan driver (lavapipe): NixOS has it with Mesa, elsewhere it
  may be a package of its own (`vulkan-swrast`, `mesa-vulkan-drivers`).
- **Your key only blinks once the prompt is on the screen.** If the popup
  can't show it within 10 seconds, behind a lock screen for example, the
  request fails instead.
- **Without it,** skagent asks for PINs with pinentry or an askpass program,
  and a desktop notification tells you while a key waits for a touch.
- **Every prompt** says which key is used and what for: a login and its host,
  a git signature, a file to decrypt. The same is logged with every signature.
- **A host is called what your `known_hosts` calls it.** ssh proves to
  skagent which host key a login is for, and skagent looks that key up in
  the files ssh keeps (`~/.ssh/known_hosts`, `/etc/ssh/ssh_known_hosts`;
  others with `--known-hosts`). A host they don't hold is shown by its
  key's fingerprint.
- **Nobody there:** a PIN prompt closes after 60 seconds without an answer, and
  a request that waits for a busy key gives up after 2 minutes.

### Styling the popup

The popup follows your desktop's light or dark setting (it asks the desktop
portal; without one, set `appearance`). Both are presets you can restyle:
colours, fonts and size. The right half of the [README picture](README.md) shows four
styles: Catppuccin Latte and Mocha, Solarized Light, and one that is nobody's
palette. Their settings are in
[`nix/screenshots/themes`](nix/screenshots/themes).

```nix
services.skagent.popup = {
  appearance = "dark"; # or "light"; default: the desktop's
  font = "IBM Plex Sans";
  monospaceFont = "Iosevka";
  fontFeatures.ss01 = true;
  scale = 1.25; # the whole popup, text included
  dark = {
    surface = "#2e3440";
    text = "#eceff4";
    accent = "#88c0d0";
  };
};
```

Six colours are enough: `surface`, `text`, `accent`, `success`, `warning` and
`error`. Borders, fields, tints and icon colours are mixed from them, so
changing `surface` alone still looks right.
`skagent-pinentry --preview touch` shows a screen with your style.

<details>
<summary>Every colour, and styling without home-manager</summary>

Each mixed colour can be set too: `secondary-text`, `muted-text`,
`faint-text`, `message-text`, `placeholder`, `border`, `field`,
`field-error`, `field-warning`, `field-active`, `field-border`, `pressed`,
`on-accent`, `on-success`, `on-warning`,
`avatar`, `avatar-missing`, `device`, `ring-track`, `ring-close`,
`ring-close-track`, `fuse`, `fuse-track`, `fuse-end`, `chip`,
`chip-warning`, `card`, `card-border`, `card-line`, `card-line-soft`,
`mark`, `mark-text`, `accent-text`, `warning-text`, `error-text` and
`success-text`. A font that isn't installed
falls back to the bundled Inter or JetBrains Mono. `details-key` (`alt`,
`control`, `super` or `none`) is the key that opens Details when pressed
alone; home-manager calls it `popup.detailsKey`.

Without home-manager, the same goes in `~/.config/skagent/config.toml`:

```toml
[popup]
appearance = "dark"
font = "IBM Plex Sans"
font-features = { ss01 = true }
scale = 1.25

[popup.dark]
surface = "#2e3440"
accent = "#88c0d0"
```

`skagent check-config` lists settings skagent would skip. A typo in the style
doesn't stop the agent: it logs a warning and keeps the preset's value.

</details>

### Sounds

The popup can make a sound when it needs you. It's silent until you name a
sound file: one for everything, or one for each thing it asks of you.

```nix
services.skagent = {
  popup.sounds = let
    sounds = "${pkgs.sound-theme-freedesktop}/share/sounds/freedesktop/stereo";
  in {
    default = "${sounds}/message.oga"; # whatever isn't set below
    plugIn = "${sounds}/device-added.oga"; # also: pin, touch
    failed = "${sounds}/dialog-error.oga"; # failed, or nobody touched it
    remote = "${sounds}/dialog-warning.oga"; # asked by another machine
  };
  # One key's own, instead of pin, touch and plugIn:
  keys."SHA256:4NU8jDPeifwDQZBds3tPVzsluIgQ6CTN6zoxKMzxIkQ".sound = ./fox.oga;
};
```

- **Once per request,** at the first thing it asks of you: with a PIN and a
  touch you hear the PIN's. A request that fails is heard again.
- **Only for a popup on your screen.** A login that needs no touch, or a
  popup behind a lock screen, makes no sound.
- **A request from another machine never sounds like your key,** nor does one
  skagent can't tell the origin of. It gets `remote`, or `default` without
  one, so you don't touch out of habit before you read who asks.
- **`pw-play` plays them,** PipeWire's player, as a notification. A sound that
  can't be played is a warning in the agent's log, and the request goes on.

<details>
<summary>Another player, and sounds without home-manager</summary>

`player` is a program and its arguments; it gets the file as the last one and
is ended after 10 seconds. home-manager brings `pw-play` along. Elsewhere it
has to be in the agent's `PATH`, or be named by its path. Sound files are
absolute paths, without `~`.

```toml
[popup.sounds]
default = "/home/me/sounds/ask.oga"
pin = "/home/me/sounds/pin.oga"
touch = "/home/me/sounds/touch.oga"
plug-in = "/home/me/sounds/plug-in.oga"
failed = "/home/me/sounds/failed.oga"
remote = "/home/me/sounds/remote.oga"
player = ["paplay"] # default: ["pw-play", "--media-role", "Notification"]

[keys."SHA256:4NU8jDPeifwDQZBds3tPVzsluIgQ6CTN6zoxKMzxIkQ"]
sound = "/home/me/sounds/fox.oga"
```

</details>

### Multiple keys

Work and personal keys work side by side, each with its own PIN cache.

- **First use:** skagent asks you to touch the security key that holds the
  key, then for the PIN, then for the touch that signs. After that it knows
  which security key holds which key, and a signature is one touch. Keys on
  different security keys can sign at the same time.
- **Replugging:** skagent recognizes a YubiKey by its serial number and any
  paired security key by its [pairing](#pairing), also after a restart (it
  keeps this in `~/.local/state/skagent/default/bindings.toml`). An unpaired key
  without a serial you pick by touch again. skagent never silently switches to
  another security key.
- **Not plugged in:** keys on a plugged-in security key are listed first, so of
  two keys a server accepts, ssh uses the one you have at hand. For a key that
  isn't plugged in, skagent waits 2 minutes and tells you which YubiKey it
  needs. When you log in, it waits for the security keys of the keys ssh
  offers next as well: with a primary and a backup key on your servers, plug
  in either, and ssh goes on with that one. Esc in the popup or Ctrl-C on
  `ssh` stops the wait, for all of them.

<details>
<summary>Several accounts on one host, like two GitHub accounts</summary>

GitHub tells your accounts apart by the key you log in with, and takes the
first one it knows. To use your work account for work repositories, tell git
which key to use there, without host aliases. With home-manager:

```nix
programs.git.includes = [
  {
    # Repositories whose remote is in the work organization
    condition = "hasconfig:remote.*.url:git@github.com:work-org/**";
    contents.core.sshCommand = "ssh -o IdentitiesOnly=yes -i ~/.ssh/work.pub";
  }
];
```

Or in `~/.gitconfig`, for everything under `~/work`, clones included:

```ini
[includeIf "gitdir:~/work/"]
    path = ~/.config/git/work.gitconfig
```

with `~/.config/git/work.gitconfig` holding:

```ini
[core]
    sshCommand = ssh -o IdentitiesOnly=yes -i ~/.ssh/work.pub
```

`-i` only needs the public key; ssh then picks that key from skagent. For a
resident key without a file, write it once with
`ssh-add -L | grep work > ~/.ssh/work.pub`.

</details>

### Signing git commits with any of your keys

git signs with one key, the one in `user.signingKey`. With a key on each of
two security keys (a backup, say), let skagent pick the one that is plugged in:

```ini
[gpg]
    format = ssh
[gpg "ssh"]
    defaultKeyCommand = skagent git-signing-key
    allowedSignersFile = ~/.config/git/allowed_signers
[skagent]
    signingKey = SHA256:4NU8jDPeifwDQZBds3tPVzsluIgQ6CTN6zoxKMzxIkQ
    signingKey = SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU
```

and no `user.signingKey`. git then signs with the first of these keys whose
security key is plugged in. With neither plugged in, skagent asks you to plug
in one of them, and git waits. A key is its fingerprint as `ssh-add -l` shows
it, `key::` and the public key, or a `.pub` file. Valid but unloaded
candidates are skipped. Derived keys of all three types are supported.
Malformed candidates are errors. Selection follows physical presence, even
if an `unlocked-detached` key could sign Git data without its device. To use
such a key while unplugged, set `user.signingKey` explicitly instead.

A repository can list keys of its own, in its `.git/config` or through an
`includeIf`. git adds those to the ones in `~/.gitconfig`; an empty value
first (`git config --add skagent.signingKey ""`) starts the list anew.

Add both keys to your forge as signing keys, and to `allowed_signers`:

```
you@example.com namespaces="git" sk-ssh-ed25519@openssh.com AAAA… work
you@example.com namespaces="git" sk-ssh-ed25519@openssh.com AAAA… backup
```

### Pairing

The first time you sign with a security key, skagent asks for one more touch
to pair with it: it puts a small credential of its own on the key. When
skagent knows which pairing to expect, the selected device must sign a fresh
challenge silently before each PIN attempt, even a cache hit. Discovery can
use a known serial to require proof, but a device that can't be associated
with a prior pairing is a first use. Pairing is not channel authentication:
see [what crosses USB](docs/ssh-derived.md#usb).

You pair each key once. On your other machines, skagent finds the credential
with your PIN, no extra touch needed. Press Esc in the popup to skip pairing,
or turn it off with `--no-pairing`.

### Agent forwarding

Agent forwarding works like with ssh-agent. By default, forwarded signatures
still need a touch on your machine. Destination constraints work too: a key added with
`ssh-add -h jump -h 'jump>target'` can log in to `jump` and from there to
`target`, but nowhere else. skagent checks every hop against the host key
signatures ssh sends (`session-bind@openssh.com`).

Through a forwarded agent, remote hosts can't load keys or make skagent forget
PINs. Every prompt says where a request comes from, git signatures included:
"through your agent forwarded to jump, then to build01". Keys of a web origin
(any application other than `ssh:...`) only sign SSH logins and
`ssh-keygen -Y sign` data, nothing a website would accept.

When a session's binding fails (a host key skagent can't read, say), ssh
forwards the agent anyway. skagent then treats every request on that
connection as coming from an unverified host: `ssh-add -h` keys stay hidden,
and no prompt names a verified host. A client that never binds its sessions
(OpenSSH before 8.9, some other ssh clients) can't be told apart from one on
this machine: its forwarded requests get the rules of local ones.

### SSH keys derived from a security key

For compatibility, the scriptable `skagent ssh new` still defaults to plain
`ssh-ed25519`. The wizard recommends `--type mldsa44-ed25519` when both ends
support it. The hardware authorizes derivation; the host signs. It prints the key's
public key line for `authorized_keys`; ssh finds the key in the agent.

```sh
$ skagent ssh new --type ed25519 --create-credential --comment "work laptop"
ssh-ed25519 AAAAC3Nz… skagent:v1:portable:touch:3f9c… work laptop
```

Keep the **complete public key line** somewhere safe off this machine. Its
comment starts with a recovery descriptor. Neither is secret, but you need
a trustworthy copy to check that you recovered the original key.
All such keys come from one credential on the security key. The first key on
a security key creates it, with one more touch, and only when asked to:
`--create-credential`. Without it, a security key without the credential
makes nothing, so a key plugged in by mistake isn't changed. Every further
key takes one touch, with or without the flag. Unlike an
`sk-ssh-ed25519` key, the private key exists in skagent's memory while it
signs, and the server can't tell whether you touched the key.

The keys of one security key share its PIN, cached under the strictest
`--pin-policy` that applies to any of them.

`--type mldsa44-ed25519` makes a post-quantum key instead, OpenSSH's
`ssh-mldsa44-ed25519` (ML-DSA-44 and Ed25519, both of which a signature has
to pass), for servers with OpenSSH 10.6:

```sh
$ skagent ssh new --type mldsa44-ed25519 --comment "work laptop"
ssh-mldsa44-ed25519 AAAAE3Nz… skagent:v1:portable:touch:mldsa44-ed25519:3f9c… work laptop
```

`--type mldsa87-p384` is an experimental second composite. Both ends need
specific support. See [the compatibility notes](README.md#-choosing-an-ssh-key).
Use `skagent ssh export backup.json` for a public recovery inventory; it
includes removed keys and isn't an enrollment list.

The composite SSH signature is post-quantum; the connection to the security
key isn't. The answer crosses USB protected by P-256. A recording decrypted
later would reveal the input for a portable key. A per-host key also needs
the TPM mix. Omitting the type from a composite descriptor gives another key.

skagent remembers the keys in `~/.local/state/skagent/default/ssh.toml`. Keep that
file: a key's descriptor is random, and the security key can't tell it. If
skagent can't read the file, it leaves it alone and makes no new key until
you fix it. Only one agent at a time changes it: a second one signs with the
keys but makes or removes none. `ssh-add -d` and `ssh-add -D` remove derived keys, which stay in
the file, marked; `skagent ssh recover` with the key's line or descriptor
brings one back:

```sh
$ skagent ssh recover "$(cat work-laptop.pub)"
```

If `ssh.toml` still holds the key, recovery restores its listing without
testing it. Otherwise skagent derives it again (PIN and touch) and checks
it against the line. A portable key can also be derived from its descriptor
alone, but without a public key to compare skagent can't tell if you used
the right security key. For **either per-host mode**, the original public
key must be in `ssh.toml`, in the configuration, or supplied with the
request. A different key is never a replacement for the one your servers
trust. `skagent ssh list` prints the lines; `skagent status` shows them under
their security key.

#### On a new machine

Name a portable key in the configuration by its line, and `skagent load` adds it
from the security key that holds it, with the PIN and no touch:

```nix
services.skagent.keys."SHA256:jSwJaTiklUj9JDnFzK8xaMOv46T0JMjXk0xTEeBC/0I" = {
  derived = "ssh-ed25519 AAAAC3Nz… skagent:v1:portable:touch:3f9c… work laptop";
  securityKey = "12345678"; # optional: only from this one (serial or pairing-…)
};
```

In `config.toml` these are `derived` and `security-key`. A key added this
way is checked by its first use: `skagent status` says "Checked: not yet"
until then. If its security key derives another key, the key is dropped,
and a load of the right security key adds it again. A key you removed
isn't added again.

#### Where a key may be used

`ssh-add -h` can't reach a derived key, so its destinations come from the
configuration, written the way `ssh-add -h` takes them:

```nix
services.skagent.keys."SHA256:jSwJaTiklUj9JDnFzK8xaMOv46T0JMjXk0xTEeBC/0I" = {
  derived = "ssh-ed25519 AAAAC3Nz… skagent:v1:portable:touch:3f9c… work laptop";
  destinations = [ "github.com" "jump>alice@build.internal" ];
};
```

skagent looks the hosts up in your `known_hosts` files when it starts, as
`ssh-add -h` does when it adds a key: restart it after adding a host. A
host the files hold no key for allows nothing, and the log says so. Like a
key added with `ssh-add -h`, such a key signs only logins into those hosts:
no git commits, no `ssh-keygen -Y sign`.

#### Keys that unlock

A key made with `--policy unlocked` is unlocked once, with the PIN and a
touch, and then signs logins from this machine without a touch:

```sh
$ skagent ssh new --type ed25519 --policy unlocked --comment "work laptop"
$ skagent ssh unlock          # or just use it: the first login offers it
```

The prompt says what you agree to ("and then keep the key unlocked: for up
to 8 hours it signs logins from this machine without a touch, until a lock,
sleep, skagent forget or an unplug ends it"); typing the PIN agrees, and with the PIN cached skagent
asks you to confirm first. In the popup a card under the PIN and the touch
says it, and the touch agrees. A standing notification shows the key while it is
unlocked, counts what it signed, and has a Stop button. The unlock ends with
whatever makes skagent [forget your PIN](#when-skagent-forgets-your-pin), the
key's `--pin-policy` lifetime and idle time, removing the key, Stop, and
unplugging the security key. A key made with `--policy unlocked-detached`
stays unlocked when you unplug it: for a machine that goes on working while
you walk away with the key. The policy is part of the key: another policy is
another public key, so nothing can turn a key that takes a touch into one
that doesn't.

Still touched for: signed data (unless `touch-signatures = "local"` for the
key), and requests through a forwarded agent. For an unlocked key that touch
only confirms: the key isn't derived again. Before it, for a request through a
forwarded agent, skagent asks you to confirm that a remote host is using a key
held in memory (or the PIN prompt says so; the popup says it in amber on the
touch); saying no ends the request. With `forwarded = "allow"` for the key,
the unlock's prompt offers the hosts you forward your agent to as well, and
their logins then go without a touch, also while an `unlocked-detached` key's
security key is unplugged. Only the agent that keeps `ssh.toml` unlocks keys.
While a key is unlocked, its private key is in skagent's memory, and anything
running as you can log in with it without you doing anything.

#### A key for this machine

By default `skagent ssh new` makes a portable key. To give each machine
its own identity, use its TPM too. Choose **one** boot policy:

| Option | When the TPM helps derive the key | Tradeoff |
| --- | --- | --- |
| `--host-secure-boot` | Only with the same Secure Boot measurements (SHA-256 PCR 7) | A Secure Boot update can cost you access permanently. |
| `--host-any-boot` | In any boot of this machine | Survives Secure Boot changes. Someone booting another OS with your security key and PIN can derive this key too. |

```console
$ skagent ssh new --type ed25519 --host-secure-boot --policy unlocked --comment "build server"
ssh-ed25519 AAAAC3Nz… skagent:v1:host:unlocked:3f9c… build server
```

If the security key has no SSH credential
yet, add `--create-credential` to the **same command**.

Both options let servers authorize and revoke machines independently. One
machine might keep its key unlocked and another take a touch for every
login. Both need access to `/dev/tpmrm0` (on NixOS, `security.tpm2.enable =
true` and membership in `tss`). Clearing or replacing the TPM loses both
kinds of key. Changing modes makes a different key.

**Before relying on either**, enroll and test another way in that needs
neither this TPM nor this security key. For example, use a portable key on
a second security key stored separately. If only authorized machines may
log in, use another authorized machine with its own security key or your
administrator's recovery process. A second security key using the same TPM
isn't enough. The saved public line can't replace a lost TPM.

**What Secure Boot adds.** Creation requires verifiable Secure Boot and a
measured PCR 7. That measurement covers policy, databases and authorities,
not the installed OS or your login. Another system, including a live image,
may match. A firmware or revocation database update, a signing authority
change, or even a dock present at boot can change the measurement. When a
saved measurement differs, skagent refuses before asking for a PIN or touch.
If the usual boot setup restores the measurement, the key works again.
Don't undo a security update: use your other login, enroll and test a new
key, then remove the old one from the servers.

`skagent ssh check-host` shows local TPM permissions, Secure Boot, PCR 7 and
whether the saved measurements in `ssh.toml` match. It doesn't need the agent
or ask either device to derive anything. A match doesn't detect a cleared TPM.
See [checking real boots](docs/research/boot-policy.md#checking-real-boots).

**What neither option does.** USB traffic alone isn't enough to derive a
per-host key, but it isn't a non-exportable TPM key. Anyone who could ask
the TPM in an allowed boot (including other `tss` users) could keep its
answers. The boot policy governs fresh derivations, not each signature from
a key already held for an unlock or batch.

#### Many logins with one touch

`skagent batch` serves SSH logins too:

```console
$ skagent batch -- ansible-playbook site.yml
```

The first login with each key takes a touch, and your PIN or a confirmation
if the PIN is cached; the prompt says that it starts a batch and for which
command. The command's further logins with that key need neither, until it
is done or the batch ends as one for [age files](#many-files-with-one-touch)
does: Stop, the screen lock, sleep, an unplug, `skagent forget`, its time.

- **Which keys:** derived keys of the policy `touch`, unless their
  configuration says `touch-logins = "always"`, and `verify-required` sk keys
  whose configuration says `touch-logins = "batch"`. Those sign with
  `up=false`, so their `authorized_keys` line needs `no-touch-required`. Keys
  that unlock keep to their unlock.
- **Logins only,** unless `touch-signatures = "batch"`: git commits and
  `ssh-keygen -Y sign` take a touch each, since nothing that verifies them
  looks for one.
- **Never through a forwarded agent:** there, every login takes a touch.
  In the popup, the first login's card says what the batch does.
- **A number:** `skagent batch --signatures 50 -- …` signs 50 at most, the
  first ones included, and refuses the command's further ones. With
  `--files` alone a batch serves no signatures, and with `--signatures`
  alone no files.

For a derived key skagent keeps the key in memory while the batch runs, as
for age files; only the agent that keeps `ssh.toml` does. Where your PIN
isn't cached (`--pin-lifetime 0`, or a `--pin-policy` that keeps none for
the key), a batch keeps nothing either.

### age

skagent decrypts [age](https://age-encryption.org) files with a key that comes
from your security key. Create an identity once, with the PIN and two touches:

```console
$ skagent age new
age1pq1…
```

If the second touch doesn't come, the identity is half made: run the same
command again, and one touch finishes it.

What it prints is an ordinary post-quantum age recipient. Anyone can encrypt to
it with age 1.3 or newer, or with rage and age's `age-plugin-pq`, without
skagent and without your key:

```console
$ age -r age1pq1… -o secret.age secret.txt
```

To decrypt, age needs an identity file. It holds no secret, only which key to
ask skagent for:

```console
$ skagent age identity > skagent-identity.txt
$ age -d -i skagent-identity.txt secret.age
```

Every file takes one touch, and the PIN if it isn't cached.

- **Also:** `age -d -j skagent` decrypts without the identity file when one
  identity is unambiguous. For several on one key, pass the desired recipient
  to `skagent age identity RECIPIENT > skagent-identity.txt` instead. A full
  file works for encrypting too (`age -e -i`), `skagent age list` prints the
  recipients skagent knows, and on another machine `skagent load` finds the
  identity on the key.
- **One recipient type per file:** age refuses to mix post-quantum recipients
  with classic ones, such as SSH host keys or `age1…` keys from `age-keygen`
  without `-pq`. Every other recipient of a file has to be an `age1pq1…` key
  too.
- **Keep a second recipient:** the key exists on that one security key and
  can't be copied. If you reset the key, block its PIN or lose it, files
  without another recipient are gone. A second security key or an offline
  `age-keygen -pq` key works.
- **Decrypting with whichever key is plugged in:** encrypt to both keys
  (`age -r` twice), and decrypt with one identity line that names both:
  `skagent age identity --any > ~/keys.txt`. age then uses the key at hand,
  and asks for either if neither is. `--short` names the keys by hashes, a
  line of about 80 characters instead of 4000; such a line decrypts but
  doesn't encrypt, so encrypt to the recipients with `-r`. Use at most 64
  post-quantum recipient stanzas per file, including backup recipients. With
  agenix-rekey, make the full line your one master identity
  ([`docs/age.md`](docs/age.md)).
- **How it works:** the security key keeps a secret that never leaves it.
  skagent derives the age key from the key's answer each time, uses it for
  that one file and wipes it. [`docs/age.md`](docs/age.md) has the details and
  what this can't protect.

#### Many files with one touch

A touch per file gets old when a tool decrypts hundreds of them. Run it in a
batch:

```console
$ skagent batch -- agenix rekey
```

The first file takes your PIN and a touch, and the prompt says that it starts
a batch and for which command. After that, the files this command decrypts
need neither. A notification counts them and has a Stop button.

For this, skagent keeps the age key in memory while the batch runs. So a batch
is bounded:

- **Only the command you ran** uses it: its processes and what they start.
  Other programs still get a touch prompt for every file.
- **It ends with the command,** or after 10 minutes if that comes first.
  `skagent batch --for 2m` asks for less, `skagent serve --batch-lifetime`
  changes the limit, and `--batch-lifetime 0` turns batches off. So does
  `--pin-lifetime 0`: a batch keeps nothing where no PIN is kept.
- **It ends early** when you lock the screen, the machine goes to sleep, you
  unplug the security key, press Stop or run `skagent forget`. What the
  command decrypts after that takes a touch per file again.
- **It can be for a number of files:** `skagent batch --files 30 -- …`
  decrypts 30 at most, the first one included, and the prompt says so. The
  command's further files are refused.

Batches need Linux 6.5 or newer. [`docs/age.md`](docs/age.md) shows the
settings for agenix-rekey.

<details>
<summary>Decrypting where skagent doesn't run, like an initrd</summary>

`age-plugin-skagent-standalone` (a package of this flake) is the same plugin
without the agent: it asks the security key itself. It is meant for an initrd
that unlocks a disk or a rescue system, with the identity files you already
have:

```console
$ rage -d -i identities.txt secret.age
```

- **One PIN per file and one touch per credential tried.** The age client asks for the PIN, rage
  through `PINENTRY_PROGRAM`; nothing is cached.
- **`identities.txt` can hold the lines of everyone** the file is encrypted
  to. The security key that is plugged in opens the file if it holds one of
  them.
- **One security key at a time:** with two plugged in it asks for no PIN.
- **It spares your PIN tries:** with fewer than 3 left it doesn't ask, and
  after a missed touch it asks for the PIN again instead of holding it.
- **Not next to skagent:** where the agent runs, its own plugin answers, and
  this one refuses.

</details>

<details>
<summary>Decrypting on a remote host, through a forwarded agent</summary>

With `ssh -A`, age on a remote host can decrypt with the security key in your
machine: the plugin there asks the forwarded agent. The remote host needs age,
`age-plugin-skagent` and the identity file. skagent only answers if you start
it with `--age-forwarding` (`services.skagent.age.forwarding`), because of what
it means:

- **Every file takes a touch** on your machine. A batch never covers a remote
  host.
- **The prompt names the host** by what your `known_hosts` calls its host
  key, or by that key, like for a forwarded login.
- **It can't tell you which file** the host wants opened. A hostile host that
  has your forwarded agent can ask for any file it holds a copy of and hope
  that you touch.

</details>
