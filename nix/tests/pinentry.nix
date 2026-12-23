# skagent-pinentry with the agent, end to end: a headless sway, the real
# popup as a layer-shell overlay, ordinary-window and queued previews,
# a virtual key, and the PIN typed on a
# virtual keyboard. Screenshots of the steps land in the test's output
# (result/*.png) for review.
#
# The real popup with the agent on a headless sway (pixman): another vendor's
# Vulkan driver and EGL library installed (stand-ins that leave a file when
# loaded, which `vulkaninfo` and `eglinfo` do) and never loaded by the popup
# with `renderer = "cpu"`, which most of the test runs with and which says it
# draws with llvmpipe; without the setting (`--renderer auto`) the popup loads
# both and draws on the CPU for lack of a GPU, and with `renderer = "gpu"` it
# doesn't show, the request fails and the key isn't asked; a layer-shell
# overlay, the key asked for its touch only after the popup said `shown`,
# behind a lock screen (swaylock) no `shown` and the request refused after 10
# s, the PIN typed with `wtype`, pairing declined with Escape, a wrong PIN
# asked again, Escape sending no PIN, the popup's process hardened like the
# agent's, no key in the journal with `WAYLAND_DEBUG` in the agent's
# environment, a failure that stays to be read and a popup that leaves by
# itself afterwards (the agent doesn't kill it), a `[popup]` style (the
# surface colour sampled from a screenshot of the 1.25 times larger window, a
# missing font falling back to Inter), the PIN field's ring only once a
# keyboard is on the seat (a sleeping `wtype` holds one; sway runs without
# input devices) and Esc leaving at once, a fake desktop portal whose caret
# doesn't blink, which the popup follows, and the popup alone, fed by a
# script: a prompt held back behind a failure dropped once the input ends and
# the popup gone after the failure's moment, a failure held back shown after
# it. A pointer on a grant receipt doesn't block the next prompt. The
# popup logs its states, and what it holds back and drops, at debug
# level to the agent's journal. Screenshots of the steps end up in
# `result/*.png`; look at them after changing the popup.
{
  pkgs,
  package,
  pinentry,
  testkey,
}:
let
  common = import ./common.nix { inherit pkgs; };
  pin = "246810";
  dir = "/run/skagent-alice";
  socket = "${runtime}/skagent/default/ssh.sock";
  # alice's XDG_RUNTIME_DIR for sway and everything talking to it.
  runtime = "/run/alice-wayland";
  touchFile = "/run/testkey-touch";
  # 500 × 500 logical pixels: the 360 × 400 px popup sits centred at 70,50.
  swayConfig = pkgs.writeText "sway.conf" ''
    output HEADLESS-1 resolution 1000x1000 scale 2
    default_border none
    xwayland disable
  '';
  # Where the graphics drivers below say that they were loaded.
  trapDir = "/run/gpu-trap";
  # A Vulkan driver and an EGL vendor library as a GPU vendor installs them,
  # which do nothing but leave a file named after the process that loaded
  # them: stand-ins for the driver of a GPU the popup has to stay away from.
  gpuTrap = pkgs.runCommandCC "gpu-trap" { } ''
    mkdir -p $out/lib $out/share/vulkan/icd.d $out/share/glvnd/egl_vendor.d
    cat > trap.c <<'EOF'
    #include <fcntl.h>
    #include <stdio.h>
    #include <string.h>
    #include <unistd.h>

    __attribute__((constructor)) static void loaded(void) {
        char name[32] = "unknown";
        char path[128];
        FILE *comm = fopen("/proc/self/comm", "r");
        if (comm != NULL) {
            if (fgets(name, sizeof name, comm) != NULL) {
                name[strcspn(name, "\n")] = 0;
            }
            fclose(comm);
        }
        snprintf(path, sizeof path, "${trapDir}/" KIND "-%s-%d", name, (int)getpid());
        int file = open(path, O_CREAT | O_WRONLY, 0644);
        if (file >= 0) {
            close(file);
        }
    }
    EOF
    $CC -shared -fPIC -DKIND='"vulkan"' -o $out/lib/libtrap_vulkan.so trap.c
    $CC -shared -fPIC -DKIND='"egl"' -o $out/lib/libtrap_egl.so trap.c
    cat > $out/share/vulkan/icd.d/trap_icd.json <<EOF
    {"file_format_version": "1.0.1", "ICD": {"library_path": "$out/lib/libtrap_vulkan.so", "api_version": "1.3.0"}}
    EOF
    cat > $out/share/glvnd/egl_vendor.d/10_trap.json <<EOF
    {"file_format_version": "1.0.0", "ICD": {"library_path": "$out/lib/libtrap_egl.so"}}
    EOF
  '';
in
pkgs.testers.runNixOSTest {
  name = "skagent-pinentry";

  nodes.machine = {
    imports = [ common.virtualKeyMachine ];
    environment.systemPackages = [
      package
      testkey
      common.makeSkStub
      common.testAskpass
      common.fakePortal
      pkgs.grim
      pkgs.imagemagick
      pkgs.libfido2
      pkgs.openssh
      pkgs.swaylock
      pkgs.wtype
      # What loads every graphics driver there is, to see the traps work.
      pkgs.mesa-demos
      pkgs.vulkan-tools
    ];
    # Mesa's lavapipe, which the popup draws with, next to a driver it
    # mustn't load; and the system's colour emoji font, as on a desktop.
    hardware.graphics = {
      enable = true;
      extraPackages = [ gpuTrap ];
    };
    fonts.packages = [ pkgs.noto-fonts-color-emoji ];
    security.polkit.enable = true;
    users.users.alice.isNormalUser = true;
    virtualisation.memorySize = 2048;
  };

  testScript = ''
    import json
    import re
    import shlex
    import time
    from typing import Callable

    def alice(command: str) -> tuple[int, str]:
        return machine.execute(f"su - alice -c {shlex.quote(command)} 2>&1")

    def alice_ok(command: str) -> str:
        status, out = alice(command)
        assert status == 0, f"{command!r} exited {status}: {out}"
        return out

    def journal(unit: str) -> str:
        return machine.succeed(f"journalctl -u {unit} --no-pager -o cat")

    def messages(unit: str) -> str:
        # The journal without the time of day: its microseconds are six
        # digits, and now and then they spell a PIN.
        return re.sub(r"T\d\d:\d\d:\d\d\.\d+Z", "", journal(unit))

    def popup_lines() -> list[str]:
        """What the popup logged (to the agent's stderr)."""
        return [line for line in journal("skagent").splitlines() if "skagent_pinentry" in line]

    def states(since: int) -> list[str]:
        shown = [re.search(r'showing seq=\d+ state="([a-z-]+)"', line) for line in popup_lines()[since:]]
        return [match.group(1) for match in shown if match]

    def logged(since: int, text: str) -> bool:
        return any(text in line for line in popup_lines()[since:])

    def wait_for(condition: Callable[[], bool], timeout: int = 30) -> None:
        """Retries `condition`, with the agent's log when it gives up."""

        def check(last_try: bool) -> bool:
            done = condition()
            if last_try and not done:
                print(journal("skagent"))
            return done

        retry(check, timeout_seconds=timeout)

    def wait_for_state(since: int, name: str, count: int = 1) -> None:
        wait_for(lambda: states(since).count(name) >= count)

    def on_screen(since: int) -> list[str]:
        """The states the popup said it has on the screen."""
        lines = popup_lines()[since:]
        names: dict[str, str] = {}
        for line in lines:
            showing = re.search(r'showing seq=(\d+) state="([a-z-]+)"', line)
            if showing:
                names[showing.group(1)] = showing.group(2)
        said = [re.search(r"shown seq=(\d+)", line) for line in lines]
        return [names[match.group(1)] for match in said if match and match.group(1) in names]

    def wait_until_shown(since: int, name: str, count: int = 1) -> None:
        """Waits until the popup has the state on the screen: from then on it can be looked at and typed into, however slow the machine."""
        wait_for(lambda: on_screen(since).count(name) >= count)

    def popup_running() -> bool:
        # By the name the process list has: its first 15 bytes.
        return machine.execute("pgrep -u alice -x skagent-pinentr")[0] == 0

    def closed() -> None:
        retry(lambda _last_try: not popup_running(), timeout_seconds=15)

    def touch() -> None:
        machine.succeed("touch ${touchFile}")

    def tries() -> str:
        device = machine.succeed("fido2-token -L | grep -F 'pinentry key' | cut -d: -f1").strip()
        return machine.succeed(f"fido2-token -I {device}")

    def start_sign(unit: str, key: str = "id_sk.pub") -> None:
        alice_ok(f"echo {unit} > ~/{unit}")
        machine.succeed(
            f"systemd-run --unit {unit} --uid alice --setenv SSH_AUTH_SOCK=${socket}"
            f" ${pkgs.openssh}/bin/ssh-keygen -Y sign -f /home/alice/{key} -n git /home/alice/{unit}"
        )

    def finished(unit: str, success: bool = True) -> None:
        machine.wait_until_succeeds(
            f"systemctl show {unit} -p ActiveState --value | grep -E '^(inactive|failed)$' >/dev/null", timeout=60
        )
        status = machine.succeed(f"systemctl show {unit} -p ExecMainStatus --value").strip()
        assert (status == "0") == success, (unit, status, journal("skagent"))

    def on_display(command: str) -> str:
        return alice_ok(f"XDG_RUNTIME_DIR=${runtime} WAYLAND_DISPLAY={display} {command}")

    def type_keys(arguments: str) -> None:
        # wtype uploads a keymap first; a Shift press and a pause let the
        # client take it in before the keys that count. Without the pause a
        # busy machine decoded a PIN with the old keymap: a wrong PIN.
        on_display(f"wtype -k Shift_L -s 300 {arguments}")

    def screenshot(name: str) -> float:
        """Saves the popup's window, returns its mean brightness (0 to 1)."""
        path = f"/tmp/shots/{name}.png"
        on_display(f"grim -g '70,50 360x400' {path}")
        machine.copy_from_machine(path)
        return float(machine.succeed(f"magick {path} -colorspace Gray -format '%[fx:mean]' info:"))

    def settle() -> None:
        """Lets the crossfade and intro animations end before a screenshot."""
        machine.sleep(2)

    def together() -> list[str]:
        """What the agent, its popup and the security key logged, in the order it happened."""
        return machine.succeed("journalctl -u skagent -u testkey --no-pager -o cat").splitlines()

    def trapped() -> list[str]:
        """The graphics drivers loaded that tell: `<vulkan or egl>-<process>-<pid>` each."""
        return machine.succeed("ls ${trapDir}").split()

    def touches() -> int:
        """How often the security key was asked for a touch."""
        return journal("testkey").count("touch requested")

    def started_with() -> str:
        """The arguments of the popup that is running."""
        popup_pid = machine.succeed("pgrep -u alice -x skagent-pinentr").strip()
        arguments = machine.succeed(f"tr '\\0' ' ' < /proc/{popup_pid}/cmdline").split()
        return " ".join(arguments[1:])

    def restart_agent(edit: str) -> None:
        """Starts the agent again with its configuration changed by the sed script `edit`."""
        machine.succeed("systemctl stop skagent")
        machine.wait_until_fails("test -e ${socket}")
        alice_ok(f"sed -i {shlex.quote(edit)} ${dir}/config.toml")
        machine.succeed(
            f"systemd-run --unit skagent --uid alice --setenv XDG_RUNTIME_DIR=${runtime}"
            f" --setenv WAYLAND_DISPLAY={display} --setenv SKAGENT_PINENTRY_LOG=skagent_pinentry=debug"
            " ${package}/bin/skagent serve --log skagent=debug"
            " --config ${dir}/config.toml --popup ${pinentry}/bin/skagent-pinentry"
        )
        machine.wait_for_file("${socket}")

    machine.wait_for_unit("multi-user.target")
    machine.succeed(
        "systemd-run --unit testkey --setenv SKAGENT_TESTKEY_PIN=${pin}"
        " ${testkey}/bin/skagent-testkey --touch file --touch-file ${touchFile}"
        " --name 'pinentry key' --serial 12345678"
    )
    machine.wait_until_succeeds("fido2-token -L | grep -F 'pinentry key' >/dev/null")

    with subtest("another vendor's graphics drivers are installed, and tell when they are loaded"):
        machine.succeed("install -d -m 1777 ${trapDir}")
        # Programs that ask for every device there is load them, as GPUI does.
        alice("vulkaninfo --summary")
        alice("eglinfo")
        assert [name.rsplit("-", 1)[0] for name in trapped()] == ["egl-eglinfo", "vulkan-vulkaninfo"], trapped()

    with subtest("set up a key, a compositor and the agent with the popup"):
        touch()
        alice_ok(
            "SSH_ASKPASS=test-askpass SSH_ASKPASS_REQUIRE=force SKAGENT_TEST_ANSWER=${pin}"
            " ssh-keygen -q -t ed25519-sk -O resident -O verify-required -O application=ssh:example"
            " -N ''' -C alice@virtual -f ~/id_sk"
        )
        alice_ok("echo \"alice $(cat ~/id_sk.pub)\" > ~/allowed")
        machine.succeed("install -d -m 0700 -o alice -g users ${dir} ${runtime} /tmp/shots")
        fingerprint = alice_ok("ssh-keygen -lf ~/id_sk.pub").split()[1]
        alice_ok(
            f"printf '[keys.\"%s\"]\\nemoji = \"🦊\"\\nlabel = \"github-work\"\\n"
            f"[security-keys.12345678]\\nname = \"Desk 5C NFC\"\\n"
            # On the CPU: this popup has to leave the drivers above alone.
            f"[popup]\\nrenderer = \"cpu\"\\n' '{fingerprint}' > ${dir}/config.toml"
        )
        machine.succeed(
            "systemd-run --unit sway --uid alice --setenv XDG_RUNTIME_DIR=${runtime}"
            " --setenv WLR_BACKENDS=headless --setenv WLR_RENDERER=pixman"
            " --setenv WLR_HEADLESS_OUTPUTS=1 --setenv WLR_LIBINPUT_NO_DEVICES=1"
            # Unwrapped: the wrapper starts a dbus-daemon, which isn't there.
            " ${pkgs.sway-unwrapped}/bin/sway --config ${swayConfig}"
        )
        # A session bus for the agent and its popup, with a desktop portal
        # whose caret doesn't blink.
        machine.succeed(
            "systemd-run --unit session-bus --uid alice ${pkgs.dbus}/bin/dbus-daemon --session --nofork"
            " --address=unix:path=${dir}/bus"
        )
        machine.wait_for_file("${dir}/bus")
        machine.succeed(
            "systemd-run --unit portal --uid alice --setenv DBUS_SESSION_BUS_ADDRESS=unix:path=${dir}/bus"
            " /run/current-system/sw/bin/fake-portal cursor-blink=false cursor-blink-time=1200"
        )
        machine.wait_until_succeeds(
            "su alice -c '${pkgs.systemd}/bin/busctl --address=unix:path=${dir}/bus call org.freedesktop.DBus"
            " /org/freedesktop/DBus org.freedesktop.DBus NameHasOwner s org.freedesktop.portal.Desktop' | grep -F 'b true'"
        )
        machine.wait_until_succeeds("ls ${runtime} | grep -E '^wayland-[0-9]+$'", timeout=30)
        display = machine.succeed("ls ${runtime} | grep -E '^wayland-[0-9]+$' | head -1").strip()
        # WAYLAND_DEBUG, as someone debugging their desktop may have it in
        # the session: with it the Wayland library logs every key it gets.
        machine.succeed(
            f"systemd-run --unit skagent --uid alice --setenv XDG_RUNTIME_DIR=${runtime}"
            f" --setenv WAYLAND_DISPLAY={display} --setenv SKAGENT_PINENTRY_LOG=skagent_pinentry=debug"
            " --setenv WAYLAND_DEBUG=1 --setenv DBUS_SESSION_BUS_ADDRESS=unix:path=${dir}/bus"
            " ${package}/bin/skagent serve --log skagent=debug"
            " --config ${dir}/config.toml --popup ${pinentry}/bin/skagent-pinentry"
        )
        machine.wait_for_file("${socket}")
        alice_ok("SSH_AUTH_SOCK=${socket} ssh-add ~/id_sk")
        assert screenshot("before") < 0.2, "the empty output isn't dark"

    def field_blue(shot: str) -> float:
        """How blue the left edge of the PIN field is in the screenshot `shot` (0 to 1): its ring in the accent, or not."""
        # The field is 24 to 336 by 296 to 348 in the window, twice that in
        # the screenshot. The ring is at its edge, the caret further in.
        return float(machine.succeed(f"magick /tmp/shots/{shot}.png -crop 12x88+48+600 -format '%[fx:mean.b-mean.r]' info:"))

    with subtest("the PIN field shows where typing goes: its ring and caret only while the popup has the keyboard, and Esc leaves at once"):
        # No keyboard on the seat yet: sway runs without input devices, and
        # nothing typed so far.
        mark = len(popup_lines())
        start_sign("keyboard")
        wait_until_shown(mark, "pin")
        settle()
        assert not logged(mark, "has the keyboard"), popup_lines()[mark:]
        # The desktop's caret doesn't blink, the portal says: nor does this one.
        wait_for(lambda: any("the caret blinks as the desktop says" in line and "half: None" in line for line in popup_lines()[mark:]))
        assert "read org.gnome.desktop.interface cursor-blink" in journal("portal")
        screenshot("pin-without-keyboard")
        without = field_blue("pin-without-keyboard")
        # A virtual keyboard that stays (wtype sleeping after a Shift, for
        # which it uploads a keymap: GPUI panics on a keyboard without
        # one): the overlay gets it.
        machine.succeed(
            f"systemd-run --unit seat-keyboard --uid alice --setenv XDG_RUNTIME_DIR=${runtime}"
            f" --setenv WAYLAND_DISPLAY={display} ${pkgs.wtype}/bin/wtype -k Shift_L -s 600000"
        )
        wait_for(lambda: logged(mark, "has the keyboard"))
        settle()
        screenshot("pin-with-keyboard")
        with_keyboard = field_blue("pin-with-keyboard")
        assert with_keyboard > without + 0.05, (without, with_keyboard)
        # Esc: the popup is off the screen at once, not once the agent
        # closes it a second later.
        type_keys("-k Escape")
        on_display("grim -g '70,50 360x400' /tmp/shots/after-escape.png")
        left = float(machine.succeed("magick /tmp/shots/after-escape.png -colorspace Gray -format '%[fx:mean]' info:"))
        machine.copy_from_machine("/tmp/shots/after-escape.png")
        assert left < 0.2, (left, popup_lines()[mark:])
        assert logged(mark, "the request ended: leaving"), popup_lines()[mark:]
        closed()
        finished("keyboard", success=False)
        assert "cancelled in the popup" in journal("skagent")
        machine.succeed("systemctl stop seat-keyboard")

    with subtest("a signature goes through the popup: PIN, touch, pairing declined, signed"):
        mark = len(popup_lines())
        start_sign("first")
        wait_until_shown(mark, "pin")
        assert logged(mark, "opened a layer-shell overlay"), popup_lines()[mark:]
        settle()
        assert screenshot("pin") > 0.8, "the popup isn't showing"
        # The process the PIN is typed into is hardened like the agent: no
        # core file, and not even the same user reads its memory.
        popup_pid = machine.succeed("pgrep -u alice -x skagent-pinentr").strip()
        machine.succeed(f"grep -E '^Max core file size +0 +0 ' /proc/{popup_pid}/limits")
        status, _ = alice(f"cat /proc/{popup_pid}/environ")
        assert status != 0, "alice could read the popup's environment"
        asking = 'touch requested operation="getAssertion" rp_id="ssh:example"'
        asked_before = journal("testkey").count(asking)
        type_keys("${pin} -k Return")
        wait_until_shown(mark, "touch")
        # Nothing of the Wayland protocol is in the journal, so no key is.
        assert "wl_keyboard" not in journal("skagent"), "the keys typed into the popup were logged"
        settle()
        assert screenshot("touch") > 0.8, "the popup isn't showing"
        # The key was asked for the touch once the popup had it on the
        # screen, faded in, and not before.
        wait_for(lambda: journal("testkey").count(asking) > asked_before)
        happened = together()
        # The popup's own line: the agent logs sending it too.
        showing = next(n for n, line in enumerate(happened) if "skagent_pinentry" in line and 'state="touch"' in line)
        number = re.search(r"showing seq=(\d+)", happened[showing])
        assert number, happened[showing]
        said = next(n for n, line in enumerate(happened) if f"shown seq={number.group(1)}" in line)
        asked = next(n for n, line in enumerate(happened) if asking in line and n > showing)
        assert showing < said < asked, (showing, said, asked)
        # Faded in first (180 ms): a screen starts out transparent, and what
        # is drawn isn't yet what is seen.
        faded = re.search(r"faded_ms=(\d+)", happened[said])
        assert faded and int(faded.group(1)) >= 180, happened[said]
        touch()
        # The first signature on the key offers to pair; Escape declines.
        wait_until_shown(mark, "pair")
        settle()
        assert screenshot("pair") > 0.8, "the popup isn't showing"
        type_keys("-k Escape")
        # "signed" shows for 900 ms, too short to catch on a screenshot.
        wait_for_state(mark, "signed")
        finished("first")
        closed()
        assert states(mark) == ["finding", "pin", "touch", "pair", "signed"], states(mark)
        assert logged(mark, "cancelled seq="), popup_lines()
        assert "pairing declined in the popup" in journal("skagent")
        out = alice_ok("ssh-keygen -Y verify -f ~/allowed -I alice -n git -s ~/first.sig < ~/first")
        assert "Good" in out, out
        assert "${pin}" not in messages("skagent"), "the PIN was logged"

    with subtest("a wrong PIN is asked for again"):
        alice_ok("XDG_RUNTIME_DIR=${runtime} skagent forget")
        mark = len(popup_lines())
        start_sign("wrong")
        wait_until_shown(mark, "pin")
        settle()
        type_keys("000000 -k Return")
        wait_until_shown(mark, "pin", count=2)
        time.sleep(0.5)
        screenshot("wrong-pin")
        type_keys("${pin} -k Return")
        wait_for_state(mark, "touch")
        touch()
        finished("wrong")
        closed()
        assert states(mark) == ["finding", "pin", "pin", "touch", "signed"], states(mark)
        assert "pin retries: 8" in tries(), "the right PIN didn't reset the counter"

    with subtest("Escape cancels without sending a PIN"):
        alice_ok("XDG_RUNTIME_DIR=${runtime} skagent forget")
        mark = len(popup_lines())
        start_sign("cancelled")
        wait_until_shown(mark, "pin")
        settle()
        type_keys("1357 -k Escape")
        finished("cancelled", success=False)
        closed()
        assert states(mark) == ["finding", "pin"], states(mark)
        assert logged(mark, "cancelled seq="), popup_lines()
        assert not logged(mark, "sent the PIN"), popup_lines()
        assert "cancelled in the popup" in journal("skagent")
        assert "pin retries: 8" in tries()

    with subtest("behind a lock screen the popup isn't on the screen, and doesn't say it is"):
        # The compositor shows the lock and nothing else. The popup draws,
        # and nobody sees it: no PIN is waited for, no key would blink.
        machine.succeed(
            f"systemd-run --unit swaylock --uid alice --setenv XDG_RUNTIME_DIR=${runtime}"
            f" --setenv WAYLAND_DISPLAY={display} ${pkgs.swaylock}/bin/swaylock -c 000000"
        )
        retry(lambda _last_try: screenshot("locked") < 0.05, timeout_seconds=10)
        mark = len(popup_lines())
        requested = journal("testkey").count("touch requested")
        start_sign("locked")
        wait_for_state(mark, "pin")
        finished("locked", success=False)
        assert not logged(mark, "shown seq="), popup_lines()[mark:]
        assert "the popup didn't show the request within 10 s" in journal("skagent")
        assert journal("testkey").count("touch requested") == requested
        closed()
        # SIGUSR1 unlocks.
        machine.succeed("systemctl kill --signal USR1 swaylock")
        machine.wait_until_fails("systemctl is-active swaylock", timeout=10)

    with subtest("a failure stays to be read, and the popup leaves by itself"):
        # A key the security key doesn't hold: the PIN is right, and the key
        # says that it has no such credential.
        alice_ok("make-sk-stub ~/missing 9 'not on the key'")
        alice_ok("SSH_AUTH_SOCK=${socket} ssh-add ~/missing")
        alice_ok("SSH_AUTH_SOCK=${socket} ssh-add -L | grep -F 'not on the key' > ~/missing.pub")
        mark = len(popup_lines())
        start_sign("missing", "missing.pub")
        wait_until_shown(mark, "pin")
        settle()
        type_keys("${pin} -k Return")
        wait_until_shown(mark, "failed")
        # The agent closed its input when it showed the failure, which stays
        # for five seconds. The popup goes then; the agent doesn't kill it.
        assert popup_running(), "the failure was gone before it could be read"
        # Its badge has popped after half a second. Not the two seconds of
        # the other pictures: on a busy machine the five were over by then.
        time.sleep(0.7)
        assert screenshot("failed") > 0.8, "the popup isn't showing"
        finished("missing", success=False)
        closed()
        assert (states(mark)[:2], states(mark)[-1]) == (["finding", "pin"], "failed"), states(mark)
        assert "the popup didn't exit after its last request" not in journal("skagent")
        alice_ok("SSH_AUTH_SOCK=${socket} ssh-add -d ~/missing.pub")

    def alone(unit: str, messages: list[tuple[float, dict]], hover: bool = False) -> float:
        """Runs the popup on its own, as the agent starts it, on the states in `messages`, each after its pause; then its input ends. Returns how long it ran, in seconds."""
        lines = "set -e\n"
        for seq, (pause, state) in enumerate(messages, start=1):
            lines += f"sleep {pause}\n"
            if hover and seq == 2:
                # The receipt's note occupies the lower part of the 500 px output.
                # Leave the cursor there past handoff. Fail if sway didn't move it.
                lines += "${pkgs.sway-unwrapped}/bin/swaymsg -s ${runtime}/sway-ipc.*.sock seat seat0 cursor set 245 450 >&2\n"
                lines += "echo cursor-on-receipt >&2; sleep 0.3\n"
            message = json.dumps({"type": "show", "seq": seq, "waiting": [], "state": state})
            lines += f"printf '%s\\n' {shlex.quote(message)}\n"
        hold = 6 if hover else 1
        alice_ok(f"cat > ~/{unit}.sh <<'EOF'\n{lines}sleep {hold}\nEOF")
        alice_ok(
            f"printf '%s\\n' 'start=$(date +%s%N)' '${pkgs.bash}/bin/bash ~/{unit}.sh | ${pinentry}/bin/skagent-pinentry --renderer cpu > /dev/null'"
            f" 'echo $(( ($(date +%s%N) - start) / 1000000 )) > ~/{unit}.ms' > ~/{unit}.run"
        )
        machine.succeed(
            f"systemd-run --unit {unit} --uid alice --setenv HOME=/home/alice --setenv PATH=/run/current-system/sw/bin"
            f" --setenv XDG_RUNTIME_DIR=${runtime} --setenv WAYLAND_DISPLAY={display}"
            f" --setenv SKAGENT_PINENTRY_LOG=skagent_pinentry=debug ${pkgs.bash}/bin/bash /home/alice/{unit}.run"
        )
        machine.wait_for_file(f"/home/alice/{unit}.ms", timeout=40)
        return int(alice_ok(f"cat ~/{unit}.ms")) / 1000

    with subtest("what was held back behind a failure isn't asked once the agent ended, and the popup leaves after the failure's moment"):
        octopus = {"emoji": "🐙", "label": "github-work", "fingerprint": "SHA256:4NU8jDPeifwDQZBds3tPVzsluIgQ6CTN6zoxKMzxIkQ"}
        github = {"kind": "login", "user": "git", "host": {"kind": "named", "name": "github.com"}, "via": None}
        too_late = {"name": "failed", "key": octopus, "security_key": None, "reason": "not-plugged-in", "request": github}
        prompt = {"name": "pin", "key": octopus, "request": github, "security_key": None, "mistake": None}
        # A request that came right after the failure asked for the PIN,
        # then ended while the failure still had its moment.
        took = alone("held-prompt", [(0, too_late), (1.5, prompt)])
        popup_said = journal("held-prompt")
        assert "held back while the final screen has its moment" in popup_said, popup_said
        assert "dropped: its request ended while it was held back" in popup_said, popup_said
        assert "shown seq=2" not in popup_said and "shown seq=1" in popup_said, popup_said
        # Gone after the failure's five seconds, long before the agent would
        # kill it (eight after closing its input).
        assert 4 < took < 7.5, (took, popup_said)
        # A failure held back is still popup_said, for its own moment.
        unplugged = {**too_late, "reason": "unplugged"}
        took = alone("held-failure", [(0, too_late), (1.5, unplugged)])
        popup_said = journal("held-failure")
        assert "shown seq=2" in popup_said and "dropped" not in popup_said, popup_said
        assert 9 < took < 13, (took, popup_said)

    with subtest("a receipt under the pointer hands off to the next visible prompt"):
        receipt = {
            "name": "signed", "key": octopus, "request": github, "security_key": None,
            "grant": {"what": {"kind": "no-touch", "scope": {"logins": True}}, "lasts_ms": 60000},
        }
        alone("hovered-receipt", [(0, receipt), (2, prompt)], hover=True)
        seen = journal("hovered-receipt")
        assert "cursor-on-receipt" in seen, seen
        assert "held back while the final screen has its moment" in seen, seen
        assert "shown seq=1" in seen and "shown seq=2" in seen, seen

    with subtest("the popup takes colours, size and fonts from [popup]"):
        machine.succeed("systemctl stop skagent")
        machine.wait_until_fails("test -e ${socket}")
        # More of the [popup] table the file ends with.
        alice_ok(
            "printf 'appearance = \"dark\"\\nscale = 1.25\\nfont = \"Comic Neue\"\\n"
            "[popup.dark]\\nsurface = \"#2e3440\"\\naccent = \"#88c0d0\"\\n' >> ${dir}/config.toml"
        )
        machine.succeed(
            f"systemd-run --unit skagent --uid alice --setenv XDG_RUNTIME_DIR=${runtime}"
            f" --setenv WAYLAND_DISPLAY={display} --setenv SKAGENT_PINENTRY_LOG=skagent_pinentry=debug"
            " ${package}/bin/skagent serve --log skagent=debug"
            " --config ${dir}/config.toml --popup ${pinentry}/bin/skagent-pinentry"
        )
        machine.wait_for_file("${socket}")
        mark = len(popup_lines())
        start_sign("styled")
        wait_until_shown(mark, "pin")
        settle()
        # 450 × 500 px instead of 360 × 400, centred: the card's top edge,
        # between the border and the picture, is where a 360 px popup has no
        # window.
        path = "/tmp/shots/styled.png"
        on_display(f"grim -g '25,0 450x500' {path}")
        machine.copy_from_machine(path)
        top = machine.succeed(
            f"magick {path} -crop 200x20+350+10 +repage -scale '1x1!' -format '%[hex:p{{0,0}}]' info:"
        ).strip()
        assert top == "2E3440", top
        assert logged(mark, 'font="Comic Neue" instead="Inter"'), popup_lines()
        # What to draw with isn't part of the style: the popup was started
        # with it.
        assert started_with() == "--renderer cpu", started_with()
        type_keys("-k Escape")
        finished("styled", success=False)
        closed()

    with subtest("on the CPU the popup loaded no other graphics driver"):
        # Every popup so far: several, with a PIN, a touch, a failure.
        assert len([line for line in popup_lines() if "drawing on the CPU" in line]) >= 4, popup_lines()
        assert logged(0, "drawing on the CPU device=llvmpipe"), popup_lines()
        assert not logged(0, "drawing on a GPU"), popup_lines()
        assert not [name for name in trapped() if "pinentr" in name], trapped()

    with subtest("without a setting the popup looks at every driver like any program, and draws on the CPU for lack of a GPU"):
        restart_agent("/^renderer = /d")
        mark = len(popup_lines())
        start_sign("auto")
        wait_until_shown(mark, "pin")
        assert started_with() == "--renderer auto", started_with()
        assert logged(mark, "drawing on the CPU: no GPU took the window"), popup_lines()[mark:]
        # It asked for every device there is, so the stand-ins were loaded.
        loaded = sorted({name.split("-")[0] for name in trapped() if "pinentr" in name})
        assert loaded == ["egl", "vulkan"], trapped()
        type_keys("-k Escape")
        finished("auto", success=False)
        closed()

    with subtest("Escape closes previews, also with a simulated queue or an optional step"):
        for preview in ["pair", "pair-unnamed", "queue", "pin-via-hops-details", "pin"]:
            unit_name = "preview-" + preview
            ordinary = " --ordinary-window" if preview == "pin" else ""
            machine.succeed(
                f"systemd-run --unit {unit_name} --uid alice --setenv XDG_RUNTIME_DIR=${runtime}"
                f" --setenv WAYLAND_DISPLAY={display} --setenv SKAGENT_PINENTRY_LOG=skagent_pinentry=debug"
                f" ${pinentry}/bin/skagent-pinentry --renderer cpu --preview {preview}{ordinary}"
            )
            wait_for(lambda: "shown seq=1" in journal(unit_name))
            if preview == "pin-via-hops-details":
                settle()
                screenshot("details-top")
                # At the end the final row must sit above the fade. Compare
                # the list itself, not the caret or the focus ring.
                type_keys("-k End")
                settle()
                screenshot("details-bottom")
                def details_image(which: str) -> str:
                    return machine.succeed(f"magick /tmp/shots/details-{which}.png -crop 620x360+50+180 -depth 8 rgb:- | sha256sum")
                assert details_image("top") != details_image("bottom"), "Details did not scroll"
                type_keys("-k Home")
                settle()
                screenshot("details-home")
                assert details_image("top") == details_image("home"), "Home did not restore Details"
            # wtype supplies the only keyboard on this seat.
            type_keys("-k Escape")
            closed()
            finished(unit_name)
            if ordinary:
                assert "opening an ordinary window" in journal(unit_name), journal(unit_name)
                assert "has the keyboard" in journal(unit_name), journal(unit_name)

    with subtest("GPU-required preview returns failure without a GPU"):
        status, diagnostic = alice(
            f"XDG_RUNTIME_DIR=${runtime} WAYLAND_DISPLAY={display} timeout 30"
            " ${pinentry}/bin/skagent-pinentry --renderer gpu --preview pin"
        )
        assert status == 1 and "only the CPU" in diagnostic, (status, diagnostic)

    with subtest("asked for a GPU the popup never draws on the CPU: it doesn't show, and the key isn't asked"):
        restart_agent("s/^\\[popup\\]$/[popup]\\nrenderer = \"gpu\"/")
        mark = len(popup_lines())
        asked = touches()
        start_sign("gpu")
        finished("gpu", success=False)
        closed()
        assert logged(mark, 'renderer = \"gpu\", and only the CPU would draw the window'), popup_lines()[mark:]
        assert not on_screen(mark), on_screen(mark)
        assert touches() == asked, together()
  '';
}
