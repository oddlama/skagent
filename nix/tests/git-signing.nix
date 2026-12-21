# `skagent git-signing-key` as git's gpg.ssh.defaultKeyCommand: of two SSH
# keys on two security keys, git signs with the first of skagent.signingKey
# that is plugged in, and asks in the popup for either when none is. The
# signature then goes on in the same popup.
#
# `skagent git-signing-key` as git's `gpg.ssh.defaultKeyCommand`, with real
# git and two YubiKeys of their own serials that unplug keeping their
# credentials (`--unplugged-file`). Both plugged in: the first of
# `skagent.signingKey` signs; the first unplugged: the second, not waited for;
# neither: the popup's `any-key` names both keys and YubiKeys (the work key,
# which answers like a YubiKey 5C NFC, with its model) and the git signature,
# the commit waits, and the signature goes on in the same popup once one is
# plugged in; a repository's own list after an empty value; cancelled in the
# popup, no commit; neither coming in time, the popup's `failed` says
# `not-plugged-in` for a git signature, without a key.
{
  pkgs,
  package,
  testkey,
}:
let
  common = import ./common.nix { inherit pkgs; };
  pin = "246810";
  dir = "/run/skagent-alice";
  socket = "${dir}/skagent/default/ssh.sock";
  popupLog = "${dir}/log";
  # Where alice's git finds the agent, for the key and for the signature.
  environment = "XDG_RUNTIME_DIR=${dir} SSH_AUTH_SOCK=${socket}";
in
pkgs.testers.runNixOSTest {
  name = "skagent-git-signing";

  nodes.machine = {
    imports = [ common.virtualKeyMachine ];
    environment.systemPackages = [
      package
      testkey
      common.fakePopup
      common.testAskpass
      pkgs.git
      pkgs.libfido2
      pkgs.openssh
    ];
    security.polkit.enable = true;
    users.users.alice.isNormalUser = true;
  };

  testScript = ''
    import json
    import shlex

    def alice(command: str) -> tuple[int, str]:
        return machine.execute(f"su - alice -c {shlex.quote('export ${environment}; ' + command)} 2>&1")

    def alice_ok(command: str) -> str:
        status, out = alice(command)
        assert status == 0, f"{command!r} exited {status}: {out}"
        return out

    def journal(unit: str) -> str:
        return machine.succeed(f"journalctl -u {unit} --no-pager -o cat")

    def touches(key: str) -> int:
        return journal(f"key-{key}").count('touch requested operation="getAssertion"')

    def touch(key: str) -> None:
        machine.succeed(f"touch /run/{key}-touch")

    def unplug(key: str) -> None:
        machine.succeed(f"touch /run/{key}-unplugged")
        machine.wait_until_fails(f"fido2-token -L | grep -F '{key} key' >/dev/null", timeout=10)

    def plug_in(key: str) -> None:
        machine.succeed(f"rm -f /run/{key}-unplugged")
        machine.wait_until_succeeds(f"fido2-token -L | grep -F '{key} key' >/dev/null", timeout=10)

    def popup_log() -> list[str]:
        # Whole lines: the fake popup may be writing the last one.
        return machine.succeed("cat ${popupLog} 2>/dev/null || true").split("\n")[:-1]

    def shown(since: int) -> list[dict]:
        lines = popup_log()[since:]
        messages = [json.loads(line) for line in lines if line.startswith("{")]
        return [message["state"] for message in messages if message["type"] == "show"]

    def names(since: int) -> list[str]:
        return [state["name"] for state in shown(since)]

    def closed() -> None:
        retry(lambda _last_try: popup_log()[-1:] == ["exit"], timeout_seconds=10)

    def commit(repo: str = "repo") -> tuple[int, str]:
        return alice(f"cd ~/{repo} && date +%s%N >> file && git add file && git commit -q -S -m change")

    def signed_with(repo: str = "repo") -> str:
        """The fingerprint the last commit was signed with, which git found good."""
        out = alice_ok(f"cd ~/{repo} && git log -1 --format='%G? %GK'").split()
        assert out[0] == "G", out
        return out[1]

    def fingerprint(key: str) -> str:
        return alice_ok(f"ssh-keygen -lf ~/{key}.pub").split()[1]

    machine.wait_for_unit("multi-user.target")
    machine.succeed("install -d -m 0700 -o alice -g users ${dir}")
    # The work key answers like a YubiKey 5C NFC: its model is known.
    for key, serial, model in [("work", 11111111, " --like-yubikey-5c-nfc"), ("personal", 22222222, "")]:
        machine.succeed(
            f"systemd-run --unit key-{key} --setenv SKAGENT_TESTKEY_PIN=${pin}"
            f" ${testkey}/bin/skagent-testkey --touch file --touch-file /run/{key}-touch"
            f" --name '{key} key' --serial {serial} --unplugged-file /run/{key}-unplugged{model}"
        )
        machine.wait_until_succeeds(f"fido2-token -L | grep -F '{key} key' >/dev/null")

    with subtest("an SSH key on each security key, both in the agent and bound to their keys"):
        for key in ["work", "personal"]:
            device = machine.succeed(f"fido2-token -L | grep -F '{key} key' | cut -d: -f1").strip()
            touch(key)
            alice_ok(
                "SSH_ASKPASS=test-askpass SSH_ASKPASS_REQUIRE=force SKAGENT_TEST_ANSWER=${pin}"
                f" ssh-keygen -q -t ed25519-sk -O resident -O verify-required -O device={device}"
                f" -O application=ssh:{key} -N ''' -C {key} -f ~/{key}"
            )
        alice_ok("umask 077 && echo ${pin} > ${dir}/pin")
        alice_ok(
            "printf '[security-keys.11111111]\\nname = \"Work YubiKey\"\\nemoji = \"🦊\"\\n"
            "[security-keys.22222222]\\nname = \"Personal YubiKey\"\\n' > ${dir}/config.toml"
        )
        machine.succeed(
            "systemd-run --unit skagent --uid alice --setenv SKAGENT_TEST_POPUP_DIR=${dir}"
            " --setenv XDG_RUNTIME_DIR=${dir} ${package}/bin/skagent serve --no-pairing --log skagent=debug"
            " --config ${dir}/config.toml --plug-in-timeout 20s"
            " --popup /run/current-system/sw/bin/fake-popup"
        )
        machine.wait_for_file("${socket}")
        retry(lambda _last_try: "machine sleeps (logind)" in journal("skagent"), timeout_seconds=10)
        alice_ok("ssh-add ~/work ~/personal")
        # A signature with each, the other one unplugged, binds each to its
        # YubiKey's serial and caches its PIN.
        alice_ok("echo hello > ~/message")
        for key, other in [("work", "personal"), ("personal", "work")]:
            unplug(other)
            touch(key)
            alice_ok(f"ssh-keygen -Y sign -f ~/{key}.pub -n test ~/message && rm ~/message.sig")
            plug_in(other)
        closed()

    with subtest("a repository whose commits git signs with skagent's choice"):
        alice_ok(
            "git config --global user.name alice && git config --global user.email alice@example.com"
            " && git config --global gpg.format ssh"
            " && git config --global gpg.ssh.defaultKeyCommand 'skagent git-signing-key'"
            " && git config --global gpg.ssh.allowedSignersFile ~/allowed_signers"
            f" && git config --global --add skagent.signingKey {fingerprint('work')}"
            " && git config --global --add skagent.signingKey \"key::$(cat ~/personal.pub)\""
            " && for key in work personal; do"
            "   echo \"alice@example.com namespaces=\\\"git\\\" $(cat ~/$key.pub)\" >> ~/allowed_signers; done"
            " && git init -q ~/repo && git init -q ~/own"
        )

    with subtest("with both plugged in, the first one listed signs"):
        before = (touches("work"), touches("personal"))
        mark = len(popup_log())
        touch("work")
        status, out = commit()
        assert status == 0, out
        assert signed_with() == fingerprint("work")
        assert (touches("work"), touches("personal")) == (before[0] + 1, before[1]), "touched the wrong key"
        closed()
        # Who asks: git's subcommand, in the repository, and the command
        # line, from the process list.
        touch_state = next(state for state in shown(mark) if state["name"] == "touch")
        assert touch_state["request"]["by"] == {
            "program": "git",
            "action": "commit",
            "directory": "~/repo",
            "command": {"words": ["git", "commit", "-q", "-S", "-m", "change"]},
        }, touch_state
        work = {"name": "Work YubiKey", "model": "YubiKey 5C NFC", "serial": 11111111, "own_name": True, "emoji": "🦊"}
        assert touch_state["security_key"] == work, touch_state
        # Known before it is found: the key is bound to it.
        finding = shown(mark)[0]
        assert finding["name"] == "finding" and finding["security_key"] == work, finding
        assert 'by="git commit, in ~/repo"' in journal("skagent")

    with subtest("with the first one unplugged, the second signs, without being waited for"):
        unplug("work")
        mark = len(popup_log())
        touch("personal")
        status, out = commit()
        assert status == 0, out
        assert signed_with() == fingerprint("personal")
        closed()
        assert "any-key" not in names(mark), names(mark)
        plug_in("work")

    with subtest("with neither plugged in, the popup asks for either, and the signature goes on in it"):
        unplug("work")
        unplug("personal")
        mark = len(popup_log())
        alice_ok("rm -f ~/status ~/out")
        machine.succeed(
            "su - alice -c " + shlex.quote(
                "export ${environment}; cd ~/repo && date +%s%N >> file && git add file"
                " && git commit -q -S -m change > ~/out 2>&1; echo $? > ~/status"
            ) + " >/dev/null 2>&1 &"
        )
        retry(lambda _last_try: "any-key" in names(mark), timeout_seconds=10)
        asked = shown(mark)[names(mark).index("any-key")]
        assert [key["label"] for key in asked["keys"]] == ["work", "personal"], asked
        assert [key["name"] for key in asked["security_keys"]] == ["Work YubiKey", "Personal YubiKey"], asked
        # Which of them holds which key, for a picture of each with its key.
        assert [holder["name"] for holder in asked["holders"]] == ["Work YubiKey", "Personal YubiKey"], asked
        # A model for the YubiKey that told it, while plugged in earlier.
        assert [key.get("model") for key in asked["security_keys"]] == ["YubiKey 5C NFC", None], asked
        assert asked["request"] == {"kind": "sign", "namespace": "git"}, asked
        # The wait's whole length and what is left of it, for its countdown.
        assert asked["wait"]["total_ms"] == 20000, asked
        assert 15000 < asked["wait"]["left_ms"] <= 20000, asked
        touch("personal")
        plug_in("personal")
        machine.wait_for_file("/home/alice/status")
        assert machine.succeed("cat /home/alice/status").strip() == "0", machine.succeed("cat /home/alice/out")
        assert signed_with() == fingerprint("personal")
        closed()
        # The PIN went with the unplug, so the replugged key asks for it.
        assert names(mark) == ["any-key", "finding", "pin", "touch", "signed"], names(mark)
        assert popup_log()[mark:].count("start") == 1, "a second popup opened for the signature"
        plug_in("work")

    with subtest("a repository lists keys of its own"):
        # The empty value drops the user's list: only personal is left.
        alice_ok(
            "cd ~/own && git config --add skagent.signingKey '''"
            " && git config --add skagent.signingKey \"key::$(cat ~/personal.pub)\""
        )
        touch("personal")
        status, out = commit("own")
        assert status == 0, out
        assert signed_with("own") == fingerprint("personal")
        closed()

    with subtest("cancelled in the popup, the commit isn't signed"):
        unplug("work")
        unplug("personal")
        alice_ok("touch ${dir}/cancel-wait")
        status, out = commit()
        assert status != 0 and "defaultKeyCommand failed" in out, out
        assert "cancelled in the popup" in journal("skagent")
        alice_ok("rm ${dir}/cancel-wait")
        closed()

    with subtest("with neither coming in time, the popup says so, and the commit isn't signed"):
        mark = len(popup_log())
        status, out = commit()
        assert status != 0 and "defaultKeyCommand failed" in out, out
        closed()
        assert names(mark) == ["any-key", "failed"], names(mark)
        failed = shown(mark)[-1]
        assert failed["reason"] == "not-plugged-in" and failed["key"] is None, failed
        assert failed["request"] == {"kind": "sign", "namespace": "git"}, failed
        assert "none of the 2 security keys asked for was plugged in within 20 s" in journal("skagent")
  '';
}
