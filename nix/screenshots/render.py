# The body of the screenshot run's script (see default.nix, which puts the
# paths in front of it): every state of the popup, drawn by skagent-pinentry
# itself on a headless sway, cut out and put together.
#
# The popup speaks its protocol on stdin, so a state is one JSON line. The
# styled ones use --preview with a configuration, like a user trying a style.

import json
import shlex
import tarfile

RUNTIME = "/run/alice-wayland"
SHOTS = "/tmp/shots"
# The popup is 360 × 400 logical pixels, centred on the 500 × 1000 output.
REGION = "70,300 360x400"
# With the card under it: the window grows as much above as below, so the
# popup stays, and the card takes at most this much under it: the popup,
# the gap and the card, down to the output's bottom edge.
CARD_REGION = "70,300 360x700"
# What the sheets are laid on, and their labels.
PAGE = {"light": "#f4f4f6", "dark": "#303036"}
INK = {"light": "#3a3a40", "dark": "#c8c8d0"}


def alice_ok(command: str) -> str:
    return machine.succeed(f"su - alice -c {shlex.quote(command)} 2>&1")


def on_display(command: str) -> str:
    return alice_ok(
        f"XDG_RUNTIME_DIR={RUNTIME} WAYLAND_DISPLAY={display}"
        f" SWAYSOCK=$(ls {RUNTIME}/sway-ipc.*.sock) {command}"
    )


def backdrop(colour: str) -> None:
    """What the output shows around the popup."""
    on_display(f"swaymsg output HEADLESS-1 bg '{colour}' solid_color")
    machine.sleep(1)


# ---------------------------------------------------------------- the data
#
# The values of design v7's reference screens: what a desk shows on a busy
# day, with hosts, paths and commands at the lengths they have.


def key(emoji: str | None, label: str) -> dict:
    return {
        "emoji": emoji,
        "label": label,
        "fingerprint": "SHA256:4NU8jDPeifwDQZBds3tPVzsluIgQ6CTN6zoxKMzxIkQ",
    }


OCTOPUS = key("🐙", "github-work")
PEN = key("🖋️", "github-sign")
SATELLITE = key("🛰️", "deploy-prod")
NO_EMOJI = key(None, "deploy-staging")
LONG_LABEL = key("🐙", "infrastructure-deploy-production-eu-west-1-bastion-access-key-01")
IDENTITY = {"emoji": None, "label": "age identity", "fingerprint": "age1pq1x34nzs…fzv49zc0k"}


def of_kind(
    base: dict, algorithm: str = "ssh-ed25519", post_quantum: bool = False, this_machine: bool = False, touch: str | None = "unlocked", any_boot: bool = False
) -> dict:
    """A key with what kind of key it is."""
    kind: dict = {"algorithm": algorithm}
    if post_quantum:
        kind["post_quantum"] = True
    if this_machine:
        kind["this_machine"] = True
    if any_boot:
        kind["any_boot"] = True
    if touch:
        kind["touch"] = touch
    return {**base, "kind": kind}


LAPTOP = of_kind(key("💼", "work laptop"))
LAPTOP_HERE = of_kind(key("💼", "work laptop"), this_machine=True)
LAPTOP_PQ = of_kind(key("💼", "work laptop"), "ssh-mldsa44-ed25519", post_quantum=True)
LAPTOP_87 = of_kind(key("💼", "work laptop"), "ssh-mldsa87-p384", post_quantum=True, this_machine=True)
LAPTOP_BOTH = of_kind(key("💼", "work laptop"), "ssh-mldsa44-ed25519", post_quantum=True, this_machine=True)
LONG_LAPTOP = of_kind(key("💼", "infrastructure-deploy-production-eu-west-1"), "ssh-mldsa44-ed25519", post_quantum=True, this_machine=True)
OTHER_IDENTITY = {"emoji": None, "label": "age identity", "fingerprint": "age1pq1m3qr47…pgcsy20p3"}
NEW_IDENTITY = {"emoji": None, "label": "New age identity", "fingerprint": ""}
NEW_SSH_KEY = {"emoji": None, "label": "New SSH key", "fingerprint": ""}
RECOVERED_SSH_KEY = {"emoji": None, "label": "SSH key", "fingerprint": ""}


def own(name: str, emoji: str, serial: int) -> dict:
    """A YubiKey the user named and gave an emoji."""
    return {"name": name, "serial": serial, "own_name": True, "emoji": emoji}


def unnamed(model: str, serial: int) -> dict:
    """A YubiKey nobody named, as the agent sends it: its model and serial."""
    grouped = f"{serial:,}".replace(",", " ")
    return {"name": f"YubiKey {grouped}", "model": model, "serial": serial}


DESK = own("Desk 5C NFC", "🦊", 41183222)
NANO = own("Keychain 5 Nano", "🐢", 19283746)
OFFICE = own("Office backup", "🦉", 20394857)
LONG_NAME = own("Office YubiKey 5C NFC, the backup in the top drawer, left side", "🗄️", 31415926)
U1 = unnamed("YubiKey 5C NFC", 41183222)
U2 = unnamed("YubiKey 5 Nano", 12345678)
U3 = unnamed("YubiKey 5C", 28461937)
U4 = unnamed("YubiKey 5 NFC", 30805412)
NITROKEY = {"name": "Nitrokey 3"}
# Another make, named by skagent's pairing with it.
TRAVEL = {"name": "Travel key", "own_name": True, "emoji": "🐸"}


def named(name: str, others: int = 0) -> dict:
    host = {"kind": "named", "name": name}
    if others:
        host["others"] = others
    return host


def host_key(fingerprint: str) -> dict:
    return {"kind": "host-key", "fingerprint": fingerprint}


UNVERIFIED = {"kind": "unverified"}
JUMP_KEY = host_key("SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU")
TARGET_KEY = host_key("SHA256:Zx6RsvKWz3HmC1Kcn+eGqvPG2Zf3M2JfXw5Yk8kq2aA")

# Hosts by their full names.
CLOUD = "ec2-203-0-113-25.eu-central-1.compute.amazonaws.com"
BUILD = "build01.prod.example.com"
BASTION = "bastion.example.com"
LONG_BASTION = "bastion.eu-central-1.corp.example.com"


def ran(words: str, wrappers: str = "") -> dict:
    """A command line as the agent sends it: the program's words, and the wrappers' in front."""
    command: dict = {"words": words.split()}
    if wrappers:
        command["wrappers"] = wrappers.split()
    return command


def caller(program: str, **known) -> dict:
    """Who asks for a signature: the program, and `command`, `action`, `repository`, `remote_command`, `directory`, `started_by`, `destination` or `shared` where known."""
    return {"program": program, **known}


PUSH = caller(
    "git", action="push", repository="oddlama/skagent.git", destination="git@github.com", command=ran("git push origin main")
)
FETCH = caller(
    "git",
    action="fetch",
    repository="oddlama/skagent.git",
    started_by="code",
    destination="git@github.com",
    command=ran("git fetch origin"),
)
COMMIT = caller("git", action="commit", directory="~/projects/skagent", started_by="code", command=ran("git commit"))
LONG_COMMIT = caller(
    "git",
    action="commit",
    directory="~/projects/customer-portal-frontend/skagent-integration",
    started_by="lazygit",
    command=ran("git commit"),
)
REBUILD = caller(
    "ssh",
    remote_command="sudo nixos-rebuild switch",
    destination="build01",
    command=ran("ssh build01 sudo nixos-rebuild switch", "timeout 40"),
)
UPTIME = caller("ssh", remote_command="uptime", destination="web1", command=ran("ssh web1 uptime"))


def login(host: dict, via: dict | None = None, by: dict | None = PUSH, user: str = "git", further: list[dict] | None = None) -> dict:
    request = {"kind": "login", "user": user, "host": host, "via": via}
    if further:
        request["further"] = further
    if by is not None:
        request["by"] = by
    return request


def sign(namespace: str, by: dict | None = COMMIT, origin: dict | None = None) -> dict:
    request = {"kind": "sign", "namespace": namespace}
    if by is not None:
        request["by"] = by
    if origin is not None:
        request["from"] = origin
    return request


def remote(host: dict, via: dict | None = None) -> dict:
    """Where a signature through a forwarded agent comes from."""
    origin = {"host": host}
    if via is not None:
        origin["via"] = via
    return origin


def decrypt(
    name: str | None,
    file: str | None = "~/nixos-config/secrets/wifi.age",
    directory: str | None = "~/nixos-config",
    command: dict | None = None,
) -> dict:
    by: dict = {"kind": "program", "name": name}
    if file is not None:
        by["file"] = file
    if directory is not None:
        by["directory"] = directory
    if command is not None:
        by["command"] = command
    return {"kind": "decrypt", "by": by}


def forwarded(host: dict, via: dict | None = None) -> dict:
    return {"kind": "decrypt", "by": {"kind": "forwarded", "host": host, "via": via}}


def scope(signatures: bool = False, forwarded: bool = False) -> dict:
    """What a grant covers: logins, and signatures, and forwarded requests."""
    covered = {"logins": True}
    if signatures:
        covered["signatures"] = True
    if forwarded:
        covered["forwarded"] = True
    return covered


def no_touch(signatures: bool = False, forwarded: bool = False, lasts_ms: int = 3600000) -> dict:
    return {"what": {"kind": "no-touch", "scope": scope(signatures, forwarded)}, "lasts_ms": lasts_ms}


def unlock(detached: bool = False, forwarded: bool = False) -> dict:
    what: dict = {"kind": "unlock", "scope": scope(forwarded=forwarded)}
    if detached:
        what["detached"] = True
    return {"what": what, "lasts_ms": 3600000}


def batched(command: str, files: bool, at_most: int | None = None, seconds: int = 600) -> dict:
    """A batch's grant: of signatures (logins) or of files."""
    of = {"kind": "files"} if files else {"kind": "signatures", "scope": scope()}
    what: dict = {"kind": "batch", "of": of, "command": ran(command)}
    if at_most is not None:
        what["at_most"] = at_most
    return {"what": what, "lasts_ms": seconds * 1000}


def in_batch(command: str, file: str = "~/nixos-config/secrets/wifi.age") -> dict:
    """The first file of a batch of decryptions, with `skagent batch --` in front."""
    return decrypt("agenix", file=file, directory=None, command=ran(command, "skagent batch --"))


GITHUB = login(named("github.com"))
GIT = sign("git")
# Before the PIN skagent doesn't know whether it creates or finishes an
# identity: it sends no `finish`, and the popup says "Set up".
CREATE = {"kind": "create"}
# After it, it does.
CREATED = {"kind": "create", "finish": False}
CREATE_SSH_KEY = {"kind": "create-ssh-key"}
RECOVER_SSH_KEY = {"kind": "recover-ssh-key"}
AGENIX = decrypt("agenix", command=ran("agenix -e secrets/wifi.age"))
REKEY = in_batch("agenix rekey")
LONG_COMMAND = "nix run .#agenix-rekey.x86_64-linux.rekey"
REKEY_FILES = batched("agenix rekey", True)
DEPLOY = login(named("web1.example.com"), by=caller("ansible-playbook", command=ran("ansible-playbook site.yml", "skagent batch --")), user="deploy")
REMOTE = login(named("github.com"), named(BUILD), by=None)
UNLOCKING = {"kind": "unlock", "command": {"words": ["skagent", "ssh", "unlock", "work laptop"]}}
CREATING = {"kind": "create-ssh-key", "command": {"words": ["skagent", "ssh", "new", "--comment=work laptop"]}}
FINISHING = {"kind": "create", "finish": True, "command": ran("skagent age new")}
REMOTE_WARNING = "remote-uses-unlocked"


def finding(a_key: dict = OCTOPUS, request: dict = GITHUB, security_key: dict | None = DESK) -> dict:
    return {"name": "finding", "key": a_key, "request": request, "security_key": security_key}


def pin(
    a_key: dict = OCTOPUS,
    request: dict = GITHUB,
    security_key: dict | None = DESK,
    tries: int | None = None,
    grant: dict | None = None,
    warning: str | None = None,
    replugged: bool = False,
) -> dict:
    mistake = None if tries is None else {"tries_left": tries}
    if mistake is not None and replugged:
        mistake["replugged"] = True
    state = {"name": "pin", "key": a_key, "request": request, "security_key": security_key, "mistake": mistake}
    if grant is not None:
        state["grant"] = grant
    if warning is not None:
        state["warning"] = warning
    return state


def load_pin(security_key: dict | None = DESK, tries: int | None = None) -> dict:
    mistake = None if tries is None else {"tries_left": tries}
    return {"name": "load-pin", "security_key": security_key, "mistake": mistake}


def touch(
    a_key: dict = OCTOPUS,
    request: dict = GITHUB,
    security_key: dict | None = DESK,
    again: bool = False,
    grant: dict | None = None,
    warning: str | None = None,
) -> dict:
    state = {
        "name": "touch",
        "key": a_key,
        "request": request,
        "security_key": security_key,
        "timeout_ms": 15000,
        "again": again,
    }
    if grant is not None:
        state["grant"] = grant
    if warning is not None:
        state["warning"] = warning
    return state


def signed(a_key: dict = OCTOPUS, request: dict = GITHUB, security_key: dict | None = DESK, grant: dict | None = None) -> dict:
    state = {"name": "signed", "key": a_key, "request": request, "security_key": security_key}
    if grant is not None:
        state["grant"] = grant
    return state


def loaded(keys: list[dict], security_key: dict | None = DESK) -> dict:
    return {"name": "loaded", "security_key": security_key, "keys": keys}


def failed(reason: str, a_key: dict | None = OCTOPUS, security_key: dict | None = DESK, request: dict | None = GITHUB, **more) -> dict:
    """A failure, with `named` or `used_up` where its reason has them."""
    state = {"name": "failed", "key": a_key, "security_key": security_key, "reason": reason, **more}
    if request is not None:
        state["request"] = request
    return state


def stuck(name: str, a_key: dict | None = OCTOPUS, security_key: dict | None = DESK, request: dict | None = GITHUB, **more) -> dict:
    """A state that waits for the user: `no-key`, `replug`, `locked`, `new-pin`, `timeout`, `wrong-key`."""
    return {"name": name, "key": a_key, "security_key": security_key, "request": request, **more}


def waited(left: int, total: int = 120) -> dict:
    """A wait for a security key of `total` seconds with `left` to go when the shot is taken: the popup counts down for the two seconds before it."""
    return {"total_ms": total * 1000, "left_ms": (left + 2) * 1000}


def any_key(keys: list[dict], security_keys: list[dict], request: dict, holders: list[dict] | None = None, wait: dict | None = None) -> dict:
    state = {"name": "any-key", "keys": keys, "security_keys": security_keys, "request": request}
    if holders is not None:
        state["holders"] = holders
    if wait is not None:
        state["wait"] = wait
    return state


def select(a_key: dict | None, security_keys: list[dict | None], request: dict | None = GITHUB) -> dict:
    state = {"name": "select", "key": a_key, "devices": len(security_keys), "timeout_ms": 30000, "security_keys": security_keys}
    if request is not None:
        state["request"] = request
    return state


def queued(count: int) -> list[dict]:
    keys = [PEN, SATELLITE, key("🦉", "night-shift"), key(None, "backup"), key("🐳", "containers")]
    return [{"key": a_key} for a_key in keys[:count]]


SEVEN = [OCTOPUS, PEN, SATELLITE, NO_EMOJI, key("🦉", "night-shift"), key("🐳", "containers"), key("🧪", "lab")]

# What a variant types to say it is shot without a keyboard on the seat.
NO_KEYBOARD = "(no keyboard)"

# Every variant: its name, the state, the requests waiting behind it, and
# what to type into it. In the order of the design's screens.
VARIANTS: list[tuple[str, dict, list[dict], str]] = [
    # A signature.
    ("finding", finding(), [], ""),
    ("finding-unknown", finding(security_key=None), [], ""),
    ("finding-agenix", finding(IDENTITY, AGENIX), [], ""),
    ("pin", pin(), [], ""),
    ("pin-typed", pin(), [], "12345"),
    # Without a keyboard on the seat: the popup hasn't it, and says how to
    # type into it.
    ("pin-no-keyboard", pin(), [], NO_KEYBOARD),
    ("wrong-pin-no-keyboard", pin(tries=6), [], NO_KEYBOARD),
    ("pin-remote-unlocked-no-keyboard", pin(LAPTOP, REMOTE, warning=REMOTE_WARNING), [], NO_KEYBOARD),
    # Tab past the empty PIN's submit and Details: its ring on Cancel.
    ("pin-tab-cancel", pin(), [], "-k Tab -s 200 -k Tab"),
    ("pin-via-jump", pin(request=login(named("github.com"), named("jump.example.com"))), [], ""),
    # Forwarded on and on: the first host and how many more, the keys of
    # those nobody named on the card, all of them in Details.
    (
        "pin-via-hops",
        pin(SATELLITE, login(named(BUILD), named("jump.example.com"), UPTIME, "root", [named(BASTION), TARGET_KEY])),
        [],
        "",
    ),
    (
        "pin-via-hops-details",
        pin(SATELLITE, login(named(BUILD), named("jump.example.com"), UPTIME, "root", [named(BASTION), TARGET_KEY])),
        [],
        "-M alt -m alt",
    ),
    ("pin-host-key", pin(request=login(JUMP_KEY)), [], ""),
    ("pin-unverified-host", pin(request=login(UNVERIFIED)), [], ""),
    ("pin-shared-host", pin(request=login(named("web1.example.com", others=2), by=UPTIME)), [], ""),
    ("pin-git", pin(request=GIT), [], ""),
    ("pin-from-ssh", pin(SATELLITE, login(JUMP_KEY, by=REBUILD, user="root")), [], ""),
    ("pin-from-editor", pin(request=login(named("github.com"), by=FETCH)), [], ""),
    ("pin-shared-connection", pin(request=login(named("github.com"), by=caller("ssh", shared="~/.ssh/cm/git@github.com:22"))), [], ""),
    (
        "pin-sshsig-file",
        pin(PEN, sign("file", by=caller("ssh-keygen", directory="~/release", command=ran("ssh-keygen -Y sign -n file -f id notes.txt")))),
        [],
        "",
    ),
    ("pin-unknown-request", pin(request={"kind": "unknown"}), [], ""),
    ("pin-sshsig-forwarded", pin(request=sign("git", by=caller("ssh", destination=BUILD, command=ran(f"ssh -A {BUILD}")), origin=remote(named(BUILD)))), [], ""),
    ("pin-sshsig-forwarded-unverified", pin(request=sign("git", by=None, origin=remote(UNVERIFIED))), [], ""),
    ("touch-sshsig-forwarded-host-key", touch(request=sign("git", by=None, origin=remote(JUMP_KEY, named(BASTION)))), [], ""),
    ("pin-no-emoji", pin(NO_EMOJI), [], ""),
    ("pin-long-label", pin(LONG_LABEL), [], ""),
    ("pin-queue-2", pin(), queued(2), ""),
    ("pin-queue-5", pin(), queued(5), ""),
    ("wrong-pin", pin(tries=6), [], ""),
    ("wrong-pin-1-left", pin(tries=1), [], ""),
    # Details, opened with Alt alone.
    ("pin-details", pin(request=login(named("github.com"), by={**PUSH, "directory": "~/projects/skagent", "started_by": "code"})), [], "-M alt -m alt"),
    ("pin-host-key-details", pin(request=login(JUMP_KEY)), [], "-M alt -m alt"),
    ("touch", touch(), [], ""),
    ("touch-again", touch(again=True), [], ""),
    ("touch-git-signature", touch(request=GIT), [], ""),
    ("touch-unnamed-yubikey", touch(security_key=U1), [], ""),
    ("touch-other-security-key", touch(security_key=NITROKEY), [], ""),
    ("touch-paired-other-make", touch(security_key=TRAVEL), [], ""),
    ("touch-long-name", touch(security_key=LONG_NAME), [], ""),
    ("select", select(OCTOPUS, [DESK, NANO, U2]), [], ""),
    ("select-other-make", select(OCTOPUS, [DESK, NITROKEY]), [], ""),
    ("signed", signed(), [], ""),
    ("signed-git", signed(request=GIT), [], ""),
    # A decryption.
    ("decrypt-pin", pin(IDENTITY, AGENIX), [], ""),
    ("decrypt-pin-unknown-program", pin(IDENTITY, decrypt(None, file=None, directory=None)), [], ""),
    ("decrypt-pin-forwarded", pin(IDENTITY, forwarded(named(BUILD))), [], ""),
    ("decrypt-pin-forwarded-via", pin(IDENTITY, forwarded(named(BUILD), named(BASTION))), [], ""),
    ("decrypt-pin-unverified", pin(IDENTITY, forwarded(UNVERIFIED)), [], ""),
    ("decrypt-touch", touch(IDENTITY, AGENIX), [], ""),
    ("decrypt-touch-forwarded", touch(IDENTITY, forwarded(JUMP_KEY)), [], ""),
    ("decrypt-touch-again", touch(IDENTITY, AGENIX, again=True), [], ""),
    ("decrypted", signed(IDENTITY, AGENIX), [], ""),
    ("decrypt-timeout", stuck("timeout", IDENTITY, request=AGENIX), [], ""),
    ("decrypt-failed-unplugged", failed("unplugged", IDENTITY, request=AGENIX), [], ""),
    ("decrypt-failed-not-on-key", failed("not-on-key", IDENTITY, request=AGENIX), [], ""),
    ("decrypt-failed-not-for-identity", failed("not-for-identity", IDENTITY, request=AGENIX), [], ""),
    ("decrypt-failed-another-identity", failed("another-identity", IDENTITY, request=AGENIX), [], ""),
    # A batch of decryptions: the first file, the batch on the card.
    ("batch-pin", pin(IDENTITY, REKEY, grant=REKEY_FILES), [], ""),
    ("batch-touch", touch(IDENTITY, REKEY, grant=REKEY_FILES), [], ""),
    ("batch-touch-files", touch(IDENTITY, REKEY, grant=batched("agenix rekey", True, 30)), [], ""),
    ("batch-touch-again", touch(IDENTITY, REKEY, again=True, grant=REKEY_FILES), [], ""),
    (
        "batch-long-command",
        touch(IDENTITY, in_batch(LONG_COMMAND, "~/nixos-config/secrets/db-password.age"), grant=batched(LONG_COMMAND, True, 300, 7200)),
        [],
        "",
    ),
    ("batch-started", signed(IDENTITY, REKEY, grant=batched("agenix rekey", True, 30)), [], ""),
    ("batch-failed-refused", failed("refused", IDENTITY, request=REKEY), [], ""),
    ("batch-failed-used-up", failed("batch-used-up", IDENTITY, request=REKEY, used_up={"of": "files", "count": 30, "command": ran("agenix rekey")}), [], ""),
    # Design v7.2: what agreeing also grants, on the card under the popup.
    ("pin-grant-logins", pin(grant=no_touch()), [], ""),
    ("pin-grant-signatures", pin(grant=no_touch(signatures=True)), [], ""),
    ("pin-grant-forwarded", pin(grant=no_touch(signatures=True, forwarded=True)), [], ""),
    ("touch-grant-logins", touch(grant=no_touch()), [], ""),
    ("touch-grant-signatures", touch(grant=no_touch(signatures=True)), [], ""),
    ("touch-grant-forwarded", touch(grant=no_touch(signatures=True, forwarded=True)), [], ""),
    ("signed-grant-logins", signed(grant=no_touch()), [], ""),
    ("signed-grant-signatures", signed(grant=no_touch(signatures=True)), [], ""),
    ("signed-grant-forwarded", signed(grant=no_touch(signatures=True, forwarded=True)), [], ""),
    ("pin-grant-soon", pin(grant=no_touch(lasts_ms=40 * 60000)), [], ""),
    ("pin-unlock", pin(LAPTOP, grant=unlock()), [], ""),
    ("touch-unlock", touch(LAPTOP, grant=unlock()), [], ""),
    ("ssh-unlock", touch(LAPTOP, UNLOCKING, grant=unlock()), [], ""),
    ("ssh-unlock-detached", touch(LAPTOP, UNLOCKING, grant=unlock(detached=True)), [], ""),
    ("ssh-unlock-forwarded", touch(LAPTOP, UNLOCKING, grant=unlock(forwarded=True)), [], ""),
    ("signed-unlock", signed(LAPTOP, UNLOCKING, grant=unlock()), [], ""),
    ("pin-batch-sign", pin(SATELLITE, DEPLOY, grant=batched("ansible-playbook site.yml", False, 50)), [], ""),
    ("touch-batch-sign", touch(SATELLITE, DEPLOY, grant=batched("ansible-playbook site.yml", False)), [], ""),
    ("signed-batch-sign", signed(SATELLITE, DEPLOY, grant=batched("ansible-playbook site.yml", False, 50)), [], ""),
    ("pin-remote-unlocked", pin(LAPTOP, REMOTE, warning=REMOTE_WARNING), [], ""),
    ("touch-remote-unlocked", touch(LAPTOP, REMOTE, warning=REMOTE_WARNING), [], ""),
    ("pin-grant-details", pin(grant=no_touch(signatures=True)), [], "-M alt -m alt"),
    ("pin-grant-logins-details", pin(grant=no_touch()), [], "-M alt -m alt"),
    # Failures to act on: they stay, with a card that says what to do.
    ("failed-no-credential", failed("no-credential", LAPTOP, request=CREATING), [], ""),
    ("failed-other-key", failed("other-security-key", None, NITROKEY, request=CREATING, named={"name": "test key two", "own_name": True}), [], ""),
    ("failed-answer-changed", failed("answer-changed"), [], ""),
    ("failed-tpm-other-key", failed("tpm-other-key", LAPTOP_HERE), [], ""),
    (
        "failed-batch-used-up",
        failed(
            "batch-used-up",
            SATELLITE,
            request=login(named("web4.example.com"), by=None, user="deploy"),
            used_up={"of": "signatures", "count": 3, "command": ran("ansible-playbook site.yml")},
        ),
        [],
        "",
    ),
    ("failed-tpm-unavailable", failed("tpm-unavailable", LAPTOP_HERE), [], ""),
    ("failed-boot-state-changed", failed("boot-state-changed", LAPTOP_HERE), [], ""),
    # Kinds of key: marks after the label.
    ("key-post-quantum", pin(LAPTOP_PQ), [], ""),
    ("key-this-machine", touch(LAPTOP_HERE), [], ""),
    ("key-both-long-label", pin(LONG_LAPTOP), [], ""),
    ("key-details", pin(LAPTOP_BOTH), [], "-M alt -m alt"),
    ("key-87", pin(LAPTOP_87), [], ""),
    ("key-87-details", pin(LAPTOP_87), [], "-M alt -m alt"),
    ("key-any-boot-details", pin(of_kind(key("💼", "work laptop"), this_machine=True, touch="every-signature", any_boot=True)), [], "-M alt -m alt"),
    # A new identity.
    ("create-pin", pin(NEW_IDENTITY, CREATE), [], ""),
    ("create-touch", touch(NEW_IDENTITY, CREATED), [], ""),
    ("create-touch-again", touch(NEW_IDENTITY, CREATED, again=True), [], ""),
    ("created", signed(NEW_IDENTITY, CREATED), [], ""),
    ("create-failed-unplugged", failed("unplugged", NEW_IDENTITY, request=CREATED), [], ""),
    ("create-ssh-key-pin", pin(NEW_SSH_KEY, CREATE_SSH_KEY), [], ""),
    ("create-ssh-key-touch", touch(NEW_SSH_KEY, CREATE_SSH_KEY), [], ""),
    ("created-ssh-key", signed(NEW_SSH_KEY, CREATE_SSH_KEY), [], ""),
    ("create-ssh-pin", pin(LAPTOP, CREATING), [], ""),
    ("create-ssh-touch", touch(LAPTOP, CREATING), [], ""),
    ("created-ssh", signed(LAPTOP_BOTH, CREATING), [], ""),
    ("finish-identity-touch", touch(NEW_IDENTITY, FINISHING), [], ""),
    ("finished-identity", signed(NEW_IDENTITY, FINISHING), [], ""),
    ("recover-ssh-key-pin", pin(RECOVERED_SSH_KEY, RECOVER_SSH_KEY), [], ""),
    ("recover-ssh-key-touch", touch(RECOVERED_SSH_KEY, RECOVER_SSH_KEY), [], ""),
    ("recovered-ssh-key", signed(RECOVERED_SSH_KEY, RECOVER_SSH_KEY), [], ""),
    # Loading keys, and pairing.
    ("load-pin", load_pin(), [], ""),
    ("load-pin-wrong", load_pin(tries=7), [], ""),
    ("load-pin-unnamed", load_pin(security_key=U1), [], ""),
    ("select-load", select(None, [DESK, U2], request=None), [], ""),
    ("pair", {"name": "pair", "security_key": DESK, "timeout_ms": 15000}, [], ""),
    ("pair-unnamed", {"name": "pair", "security_key": U1, "timeout_ms": 15000}, [], ""),
    ("loaded-1", loaded([OCTOPUS]), [], ""),
    ("loaded-age", dict(loaded([]), age_identities=1), [], ""),
    ("loaded-derived", dict(loaded([]), derived_keys=2), [], ""),
    ("loaded-mixed", dict(loaded([OCTOPUS]), derived_keys=2, age_identities=3), [], ""),
    ("loaded-3", loaded([OCTOPUS, PEN, SATELLITE]), [], ""),
    ("loaded-7", loaded(SEVEN), [], ""),
    ("loaded-unnamed", loaded([OCTOPUS, PEN], security_key=U1), [], ""),
    # Waiting for a security key.
    # Waiting for a security key: each at another point of its two
    # minutes, like the design's.
    ("no-key-known", stuck("no-key", wait=waited(97)), [], ""),
    ("no-key-unknown", stuck("no-key", security_key=None, wait=waited(83)), [], ""),
    ("no-key-loading", stuck("no-key", None, None, None, wait=waited(64)), [], ""),
    ("wrong-key", stuck("wrong-key", other=NANO, wait=waited(74)), [], ""),
    ("wrong-key-other-unnamed", stuck("wrong-key", other=U2, wait=waited(52)), [], ""),
    ("wrong-key-other-unknown", stuck("wrong-key", other=None, wait=waited(31)), [], ""),
    ("any-key", any_key([OCTOPUS, OCTOPUS], [DESK, NANO], GIT, holders=[DESK, NANO], wait=waited(103)), [], ""),
    ("any-key-two-ssh-keys", any_key([OCTOPUS, PEN], [DESK, NANO], GIT, holders=[DESK, NANO], wait=waited(88)), [], ""),
    ("any-key-unnamed", any_key([OCTOPUS, OCTOPUS], [U2, U3], GIT, holders=[U2, U3], wait=waited(71)), [], ""),
    ("any-key-age", any_key([IDENTITY, OTHER_IDENTITY], [DESK, NANO], AGENIX, holders=[DESK, NANO], wait=waited(60)), [], ""),
    ("any-key-serials", any_key([IDENTITY, OTHER_IDENTITY], [U3, U4], REKEY, holders=[U3, U4], wait=waited(44)), [], ""),
    ("any-key-three", any_key([OCTOPUS] * 3, [U2, U3, U4], GIT, holders=[U2, U3, U4], wait=waited(26)), [], ""),
    ("any-key-none-known", any_key([OCTOPUS], [], GIT, wait=waited(9)), [], ""),
    (
        "any-key-four",
        any_key(
            [IDENTITY] * 4,
            [DESK, NANO, OFFICE, U2],
            decrypt("agenix", file="secrets/db.age"),
            holders=[DESK, NANO, OFFICE, U2],
            wait=waited(6),
        ),
        [],
        "",
    ),
    # The three moments of a wait: just started, halfway, its last seconds.
    ("no-key-just-started", stuck("no-key", wait=waited(118)), [], ""),
    ("no-key-halfway", stuck("no-key", wait=waited(60)), [], ""),
    ("no-key-last-seconds", stuck("no-key", wait=waited(7)), [], ""),
    # A login whose wait takes the security key of the key ssh offers next:
    # the backup asked for first, the everyday key as good.
    ("any-key-login", any_key([key("🛟", "backup"), OCTOPUS], [NANO, DESK], GITHUB, holders=[NANO, DESK], wait=waited(97)), [], ""),
    ("any-key-just-started", any_key([OCTOPUS, OCTOPUS], [DESK, NANO], GIT, holders=[DESK, NANO], wait=waited(118)), [], ""),
    ("any-key-halfway", any_key([OCTOPUS, OCTOPUS], [DESK, NANO], GIT, holders=[DESK, NANO], wait=waited(60)), [], ""),
    ("any-key-last-seconds", any_key([OCTOPUS, OCTOPUS], [DESK, NANO], GIT, holders=[DESK, NANO], wait=waited(7)), [], ""),
    ("replug", stuck("replug", tries_left=5), [], ""),
    # Waited for: one step at a time, one fuse across both.
    ("replug-unplug", stuck("replug", tries_left=5, step="unplug", wait=waited(110)), [], ""),
    ("replug-plug-in", stuck("replug", tries_left=5, step="plug-in", wait=waited(89)), [], ""),
    ("pin-after-replug", pin(tries=5, replugged=True), [], ""),
    ("failed-not-replugged", failed("not-replugged"), [], ""),
    ("replug-tries-unknown", stuck("replug", tries_left=None), [], ""),
    # Dead ends.
    ("locked", stuck("locked"), [], ""),
    ("new-pin", stuck("new-pin"), [], ""),
    ("new-pin-other-make", stuck("new-pin", security_key=NITROKEY), [], ""),
    ("locked-other-make", stuck("locked", security_key=NITROKEY), [], ""),
    ("timeout", stuck("timeout"), [], ""),
    # Failures.
    ("failed-unplugged", failed("unplugged"), [], ""),
    ("failed-refused", failed("refused"), [], ""),
    ("failed-not-on-key", failed("not-on-key"), [], ""),
    ("failed-no-pin", failed("no-pin"), [], ""),
    ("failed-not-plugged-in", failed("not-plugged-in"), [], ""),
    ("failed-not-plugged-in-unknown", failed("not-plugged-in", security_key=None), [], ""),
    ("failed-not-plugged-in-any", failed("not-plugged-in", a_key=None, security_key=None, request=GIT), [], ""),
    ("failed-duplicate", failed("duplicate"), [], ""),
    ("failed-unrecognized", failed("unrecognized"), [], ""),
    ("failed-other", failed("other"), [], ""),
    ("failed-unplugged-loading", failed("unplugged", a_key=None, request=None), [], ""),
    # The long values: what has to give way.
    ("pin-long-host", pin(request=login(named(CLOUD), by=UPTIME, user="ec2-user")), [], ""),
    ("pin-via-long-hosts", pin(SATELLITE, login(named(BUILD), named(LONG_BASTION), by=REBUILD, user="root")), [], ""),
    ("pin-via-host-keys", pin(SATELLITE, login(TARGET_KEY, JUMP_KEY, by=REBUILD, user="root")), [], ""),
    (
        "pin-from-long-destination",
        pin(
            SATELLITE,
            login(
                named(BUILD),
                by=caller(
                    "ssh",
                    remote_command="sudo systemctl restart postgresql-replication.service && journalctl -fu postgresql",
                    started_by="nixos-rebuild",
                    command=ran("ssh build01 sudo systemctl restart postgresql-replication.service ; journalctl -fu postgresql"),
                ),
                user="root",
            ),
        ),
        [],
        "",
    ),
    ("touch-from-long-directory", touch(request=sign("git", by=LONG_COMMIT), security_key=U1), [], ""),
    (
        "pin-shared-connection-hashed",
        pin(request=login(JUMP_KEY, by=caller("ssh", shared="~/.ssh/cm-3f2a9c41d07be6a85512c0de9a44b7310c5e2f18"))),
        [],
        "",
    ),
    ("decrypt-touch-forwarded-long-host", touch(IDENTITY, forwarded(named(CLOUD)), security_key=U1), [], ""),
    (
        "decrypt-touch-long-file",
        touch(IDENTITY, decrypt(None, file="~/nixos-config/hosts/build01/secrets/services/postgresql/replication-password.age", directory=None)),
        [],
        "",
    ),
    (
        "batch-touch-files-long-command",
        touch(IDENTITY, in_batch(LONG_COMMAND), security_key=U1, grant=batched(LONG_COMMAND, True, 300, 7200)),
        [],
        "",
    ),
    (
        "pin-grant-forwarded-long",
        pin(LONG_LAPTOP, login(named(CLOUD), by=UPTIME, user="ec2-user"), grant=no_touch(signatures=True, forwarded=True)),
        [],
        "",
    ),
    # A two-line headline, a two-line command and a message: the message
    # is the first to run out of room.
    (
        "pin-batch-sign-long-wrong-pin",
        pin(
            SATELLITE,
            login(
                named(CLOUD),
                by=caller("ansible-playbook", command=ran("ansible-playbook site.yml --limit production-webservers", "skagent batch --signatures 50 --")),
                user="deploy",
            ),
            tries=6,
            grant=batched("ansible-playbook site.yml --limit production-webservers", False, 50),
        ),
        [],
        "",
    ),
    ("touch-remote-unlocked-long", touch(LONG_LAPTOP, login(named(CLOUD), named(BUILD), by=None, user="ec2-user"), warning=REMOTE_WARNING), [], ""),
    ("ssh-unlock-detached-long", touch(LONG_LAPTOP, {"kind": "unlock", "command": {"words": ["skagent", "ssh", "unlock", LONG_LAPTOP["label"]]}}, LONG_NAME, grant=unlock(detached=True)), [], ""),
    ("timeout-unnamed-yubikey", stuck("timeout", security_key=U2), [], ""),
    ("failed-unplugged-unnamed-yubikey", failed("unplugged", security_key=U2), [], ""),
    ("failed-duplicate-unnamed-yubikey", failed("duplicate", security_key=U2), [], ""),
    ("decrypt-failed-unplugged-unnamed-yubikey", failed("unplugged", IDENTITY, security_key=U2, request=AGENIX), [], ""),
    ("wrong-key-unnamed-yubikeys", stuck("wrong-key", SATELLITE, U3, other=U2, wait=waited(52)), [], ""),
    (
        "touch-everything-long",
        touch(LONG_LABEL, login(named(CLOUD), named(LONG_BASTION), by=LONG_COMMIT, user="ec2-user"), LONG_NAME),
        queued(5),
        "",
    ),
]

# The styled popups: a name, the configuration, light or dark, and the
# screen to show.
STYLED = [
    ("catppuccin-latte", "catppuccin", "light", "queue"),
    ("solarized-light", "solarized-light", "light", "signed"),
    ("catppuccin-mocha", "catppuccin", "dark", "batch-touch"),
    ("gruvbox-dark", "gruvbox-dark", "dark", "loaded"),
    ("terminal", "terminal", "dark", "wrong-pin"),
]

# The README's picture, two rows of four: the light ones above the dark
# ones, each row from the preset to the styles, Catppuccin's two under each
# other. A popup is a variant in a preset ("light", "dark") or a styled one
# ("styled"). Eight different screens, and no two of a kind above each
# other.
README_ROWS = [
    [("light", "load-pin"), ("light", "touch"), ("styled", "catppuccin-latte"), ("styled", "solarized-light")],
    [("dark", "wrong-key"), ("dark", "loaded-3"), ("styled", "catppuccin-mocha"), ("styled", "terminal")],
]

readme_shots = {shot for row in README_ROWS for shot in row}

# Between the popups of the README's picture, in the pixels of the shots.
GAP = 48

# ------------------------------------------------------------- the drawing

shot_number = 0


def shoot(path: str, command: str, typed: str = "", region: str = REGION) -> None:
    """Runs the popup with `command`, lets it settle, and saves `region` of the output: the popup's window, or more. `typed` NO_KEYBOARD: no keyboard on the seat."""
    global shot_number
    keyboard_on_seat = typed != NO_KEYBOARD
    if not keyboard_on_seat:
        typed = ""
    shot_number += 1
    unit = f"popup-{shot_number}"
    machine.succeed(
        f"systemd-run --unit {unit} --uid alice --setenv XDG_RUNTIME_DIR={RUNTIME}"
        f" --setenv WAYLAND_DISPLAY={display} --setenv SKAGENT_PINENTRY_LOG=skagent_pinentry=debug"
        f" --setenv PATH=/run/current-system/sw/bin /bin/sh -c {shlex.quote(command)}"
    )
    machine.wait_until_succeeds(f"journalctl -u {unit} -o cat | grep -F 'opened a layer-shell overlay' >/dev/null", timeout=60)
    # A keyboard on the seat once the popup is open (wtype, sleeping after
    # a Shift): the popup has it, as on a desk, and a PIN field shows it.
    # Not before: a keyboard there when GPUI starts makes it panic here
    # (docs/pinentry.md, where typing goes).
    keyboard = f"keyboard-{shot_number}"
    if keyboard_on_seat:
        machine.succeed(
            f"systemd-run --unit {keyboard} --uid alice --setenv XDG_RUNTIME_DIR={RUNTIME}"
            f" --setenv WAYLAND_DISPLAY={display} --setenv PATH=/run/current-system/sw/bin wtype -k Shift_L -s 120000"
        )
        machine.succeed(
            f"for tenth in $(seq 1 100); do journalctl -u {unit} -o cat | grep -qF 'has the keyboard' && exit 0; sleep 0.1; done; exit 1"
        )
    # The intro and the crossfade.
    machine.sleep(2)
    if typed:
        # wtype uploads a keymap first; a Shift press and a pause let the
        # popup take it in before the keys that count. Text to type, or
        # wtype's own arguments (`-M alt -m alt`: Alt pressed alone).
        keys = typed if typed.startswith("-") else shlex.quote(typed)
        on_display(f"wtype -k Shift_L -s 300 {keys}")
        machine.sleep(1)
    on_display(f"grim -g '{region}' {path}")
    machine.succeed(f"systemctl stop {unit}" + (f" {keyboard}" if keyboard_on_seat else ""))
    said = machine.succeed(f"journalctl -u {unit} -o cat")
    assert "skipped a setting" not in said and "the agent sent something else" not in said, said


def in_protocol(theme: str, state: dict, waiting: list[dict]) -> str:
    """The popup as the agent runs it, shown `state`."""
    message = {"type": "show", "seq": 1, "waiting": waiting, "state": state}
    machine.succeed(f"cat > {SHOTS}/input <<'EOF'\n{json.dumps(message, ensure_ascii=False)}\nEOF")
    return f"(cat {SHOTS}/input; sleep 600) | {PINENTRY} --steady-caret --theme {theme}"


# The states that ask with a host nobody named: a card under the popup.
ASKING = {"finding", "pin", "touch", "select", "wrong-key", "any-key", "no-key", "replug", "timeout"}


# The failures that stay with a card that says what to do.
TO_ACT_ON = {"no-credential", "other-security-key", "answer-changed", "tpm-other-key", "batch-used-up", "tpm-unavailable", "boot-state-changed"}


def has_card(state: dict) -> bool:
    """Whether the popup shows a card under it for `state`: a host key's fingerprint, what agreeing also grants, what to do."""
    request = state.get("request") or {}
    if state.get("grant") or state["name"] in ("locked", "new-pin", "pair"):
        return True
    if state["name"] == "failed":
        return state["reason"] in TO_ACT_ON
    if state["name"] not in ASKING:
        return False
    if request.get("kind") == "login":
        hosts = [request.get("host"), request.get("via"), *request.get("further", [])]
    elif request.get("kind") == "decrypt" and request["by"]["kind"] == "forwarded":
        by = request["by"]
        hosts = [by.get("host"), by.get("via"), *by.get("further", [])]
    elif request.get("kind") in ("sign", "unknown") and request.get("from"):
        origin = request["from"]
        hosts = [origin.get("host"), origin.get("via"), *origin.get("further", [])]
    else:
        return False
    return any(host and host.get("kind") == "host-key" for host in hosts)


def shoot_with_card(raw: str, final: str, command: str, typed: str) -> None:
    """A popup with its card: taller, and cut out by a mask of its own, from a shot on white and one on black."""
    white, mask = f"{SHOTS}/card-white.png", f"{SHOTS}/card-alpha.png"
    backdrop("#ffffff")
    shoot(white, command, typed, CARD_REGION)
    backdrop("#000000")
    shoot(raw, command, typed, CARD_REGION)
    machine.succeed(f"magick {white} {raw} -compose difference -composite -colorspace Gray -negate {mask}")
    cut_out(raw, final, mask)
    # Nothing under a short card.
    machine.succeed(f"magick {final} -trim +repage {final}")


def cut_out(raw: str, final: str, mask: str = f"{SHOTS}/alpha.png") -> None:
    """The popup alone, on nothing: where the black behind it showed through, it goes, and the colours it dimmed get their own back."""
    machine.succeed(
        f"magick {raw} {mask} -alpha off -compose CopyAlpha -composite -alpha disassociate"
        f" '(' {mask} -alpha off ')' -compose CopyAlpha -composite -strip PNG32:{final}"
    )


machine.wait_for_unit("multi-user.target")
machine.succeed(f"install -d -m 0700 -o alice -g users {RUNTIME} {SHOTS}")
machine.succeed(
    f"systemd-run --unit sway --uid alice --setenv XDG_RUNTIME_DIR={RUNTIME}"
    " --setenv WLR_BACKENDS=headless --setenv WLR_RENDERER=pixman"
    " --setenv WLR_HEADLESS_OUTPUTS=1 --setenv WLR_LIBINPUT_NO_DEVICES=1"
    f" --setenv PATH=/run/current-system/sw/bin {SWAY} --config {SWAY_CONFIG}"
)
machine.wait_until_succeeds(f"ls {RUNTIME} | grep -E '^wayland-[0-9]+$'", timeout=30)
display = machine.succeed(f"ls {RUNTIME} | grep -E '^wayland-[0-9]+$' | head -1").strip()
machine.wait_until_succeeds(f"ls {RUNTIME}/sway-ipc.*.sock", timeout=30)

with subtest("the popup's outline: one still screen on black and on white"):
    # What differs between the two is what shows through: the corners.
    locked = stuck("locked")
    for colour, name in [("#ffffff", "white"), ("#000000", "black")]:
        backdrop(colour)
        shoot(f"{SHOTS}/on-{name}.png", in_protocol("light", locked, []))
    machine.succeed(
        f"magick {SHOTS}/on-white.png {SHOTS}/on-black.png -compose difference -composite"
        f" -colorspace Gray -negate {SHOTS}/alpha.png"
    )
    # Nothing of the popup in the corner, nothing behind it in the middle.
    corner, inside = machine.succeed(
        f"magick {SHOTS}/alpha.png -format '%[fx:p{{0,0}}.r] ' -write info: -gravity center -crop 600x600+0+0"
        " -format '%[fx:minima]' info:"
    ).split()
    assert float(corner) < 0.01 and float(inside) > 0.99, (corner, inside)

with subtest("every state, light and dark"):
    for theme in ["light", "dark"]:
        machine.succeed(f"install -d -o alice -g users {SHOTS}/raw-{theme} {SHOTS}/matrix/{theme}")
        for name, state, waiting, typed in VARIANTS:
            if README_ONLY and (theme, name) not in readme_shots:
                continue
            raw = f"{SHOTS}/raw-{theme}/{name}.png"
            final = f"{SHOTS}/matrix/{theme}/{name}.png"
            if has_card(state):
                shoot_with_card(raw, final, in_protocol(theme, state, waiting), typed)
            else:
                shoot(raw, in_protocol(theme, state, waiting), typed)
                cut_out(raw, final)

with subtest("styled: a configuration each, as --preview shows it"):
    machine.succeed(f"install -d -o alice -g users {SHOTS}/raw-styled {SHOTS}/styled")
    for name, config, theme, screen in STYLED:
        if README_ONLY and ("styled", name) not in readme_shots:
            continue
        raw = f"{SHOTS}/raw-styled/{name}.png"
        shoot(raw, f"{PINENTRY} --preview {screen} --theme {theme} --config {THEMES[config]}")
        cut_out(raw, f"{SHOTS}/styled/{name}.png")

with subtest("the sheets and the README's picture"):
    machine.succeed(f"install -d {SHOTS}/readme")
    if not README_ONLY:
        for theme in ["light", "dark"]:
            files = " ".join(f"{SHOTS}/matrix/{theme}/{name}.png" for name, _, _, _ in VARIANTS)
            machine.succeed(
                f"magick montage -background '{PAGE[theme]}' -fill '{INK[theme]}' -font {LABEL_FONT} -pointsize 20"
                f" -label '%t' {files} -tile 8x -gravity north -geometry 360x720+20+14 -strip {SHOTS}/matrix/sheet-{theme}.png"
            )
    rows = " ".join(
        "'(' "
        + " ".join(
            f"{SHOTS}/styled/{name}.png" if kind == "styled" else f"{SHOTS}/matrix/{kind}/{name}.png"
            for kind, name in row
        )
        + f" -background none +smush {GAP} ')'"
        for row in README_ROWS
    )
    machine.succeed(f"magick {rows} -background none -smush {GAP} -strip {SHOTS}/readme/skagent-popup.png")

machine.succeed(f"tar -C {SHOTS} -cf /tmp/screenshots.tar matrix styled readme")
machine.copy_from_machine("/tmp/screenshots.tar")
with tarfile.open(machine.out_dir / "screenshots.tar") as archive:
    archive.extractall(machine.out_dir, filter="data")
(machine.out_dir / "screenshots.tar").unlink()
