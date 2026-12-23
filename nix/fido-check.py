"""Compare a dedicated, pre-enrolled physical test key to a VM test key.

No enrollment or deletion here. The test owns the `conformance` instance,
not the user's regular agent. Input is never a PIN: the agent prompts.
"""

import argparse
import base64
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

NATIVE = b"sk-ssh-ed25519@openssh.com"
APP = b"ssh:skagent-check"
MSG = b"skagent hardware check\n"
SCENARIOS = (
    "discovery",
    "verified-presence",
    "derivation",
    "retries",
    "cancel",
    "timeout",
    "replug",
    "lockout",
)


class CheckFailed(Exception):
    """Only our own messages are safe to print."""


def require(condition, reason):
    if not condition:
        raise CheckFailed(reason)


def say(message):
    print(message, file=sys.stderr, flush=True)


def run(*command, data=b"", timeout=95):
    result = subprocess.run(command, input=data, capture_output=True, timeout=timeout, check=False)
    require(result.returncode == 0, f"{command[0]} failed; check the test instance and device")
    return result.stdout


def agent(*args):
    return run("skagent", "--instance", "conformance", *args)


def confirm(message, expected):
    say(f"{message} Type {expected!r} to continue:")
    require(input() == expected, "cancelled")


def capabilities(path):
    require(re.fullmatch(r"/dev/hidraw[0-9]+", path), "expected a hidraw device path")
    devices = json.loads(agent("devices", "--json"))
    require(
        len(devices) == 1 and devices[0]["path"] == path, "connect only the specified test device"
    )
    observation = devices[0]["observation"]
    require(observation["state"] == "reported", "device unavailable")
    info = observation["info"]
    require(
        info["pin_set"] and info["credential_management"], "need a PIN and credential management"
    )
    require(
        {"credProtect", "hmac-secret"}.issubset(info["extensions"]), "required extensions missing"
    )
    # Don't forward vendor strings, device paths or persistent identifiers.
    return {
        "firmware": info["firmware"],
        "ctap": sorted(
            v for v in info["versions"] if re.fullmatch(r"(?:FIDO|U2F)_[0-9_]+(?:PRE)?", v)
        ),
        "cose": sorted(info["algorithms"]),
        "protocols": sorted(info["pin_protocols"]),
        "extensions": sorted(
            set(info["extensions"]) & {"credProtect", "hmac-secret", "hmac-secret-mc"}
        ),
        "resident": info["resident_keys"],
    }


def retry_count(path):
    info = run("fido2-token", "-I", path, timeout=10)
    found = re.search(rb"^pin retries: (\d+)", info, re.MULTILINE)
    require(found and int(found[1]) >= 4, "missing or low PIN retry count; stopping")
    return int(found[1])


def inventory():
    status = json.loads(agent("status", "--json"))
    require(not status["batches"] and not status["removed"], "use an isolated test instance")
    require(
        len(status["security_keys"]) == 1 and not any(status["unbound"].values()), "unexpected keys"
    )
    device = status["security_keys"][0]
    require(device["plugged_in"] and device["pairing"], "need the pre-paired test key")
    require(not device["age_identities"], "use a dedicated test key without age identities")
    (native,) = device["ssh_keys"]
    (derived,) = device["derived_keys"]
    require(
        not native["grant"] and not native["destinations"], "expected an ordinary resident test key"
    )
    require(
        derived["descriptor"].startswith("skagent:v1:portable:touch:mldsa44-ed25519:")
        and derived["policy"] == "touch"
        and not derived["unchecked"]
        and not derived["destinations"],
        "expected a verified portable touch-policy test key",
    )
    return device["pairing"], native, derived


def field(data):
    require(len(data) >= 4, "missing SSH string")
    end = int.from_bytes(data[:4], "big") + 4
    require(end <= len(data), "short SSH string")
    return data[4:end], data[end:]


def check_native(blob):
    kind, rest = field(base64.b64decode(blob, validate=True))
    _, rest = field(rest)
    app, rest = field(rest)
    require(
        kind == NATIVE and app == APP and not rest, "not the dedicated skagent-check credential"
    )


def flags(signature):
    # Parse only after stock ssh-keygen has verified this SSHSIG.
    data = base64.b64decode(b"".join(signature.splitlines()[1:-1]), validate=True)
    require(data[:10] == b"SSHSIG\0\0\0\1", "unexpected SSHSIG version")
    rest = data[10:]
    for _ in range(4):
        _, rest = field(rest)
    inner, rest = field(rest)
    kind, inner = field(inner)
    _, tail = field(inner)
    require(kind == NATIVE and not rest and len(tail) == 5, "malformed security key signature")
    return tail[0]


def sign_args(public):
    return ("ssh-keygen", "-Y", "sign", "-f", str(public), "-n", "skagent-check")


def sign(public):
    say(f"Touch for {public.stem} when asked.")
    signature = run(*sign_args(public), data=MSG)
    sig = public.with_suffix(".sig")
    sig.write_bytes(signature)
    allowed = public.with_suffix(".allowed")
    allowed.write_bytes(b"test " + public.read_bytes())
    run(
        "ssh-keygen",
        "-Y",
        "verify",
        "-f",
        str(allowed),
        "-I",
        "test",
        "-n",
        "skagent-check",
        "-s",
        str(sig),
        data=MSG,
    )
    return signature


def lifecycle(public, identity, report):
    # The operator sees the physical blink; don't count an early refusal as
    # cancellation, or print an unverified failure message from the device.
    results = report["results"]
    results["cancel"] = "fail"
    say("Do NOT touch. Wait for the blink, then press Enter to revoke the request.")
    with subprocess.Popen(
        sign_args(public), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
    ) as child:
        try:
            child.stdin.write(MSG)
            child.stdin.close()
            input()
            require(child.poll() is None, "no pending operation to cancel")
            agent("forget")
            require(child.wait(timeout=10) != 0 and not child.stdout.read(), "revocation failed")
        finally:
            if child.poll() is None:
                child.kill()
    sign(public)
    results["cancel"] = "pass"
    results["timeout"] = "fail"
    say("Do NOT touch this time. Let the request time out (use pinentry, not the retry popup).")
    start = time.monotonic()
    attempt = subprocess.run(
        sign_args(public), input=MSG, capture_output=True, timeout=90, check=False
    )
    elapsed = time.monotonic() - start
    require(attempt.returncode != 0 and not attempt.stdout and elapsed >= 5, "no observed timeout")
    confirm("Did the key blink and time out without a signature?", "yes")
    report["timeout_seconds"] = round(elapsed, 1)
    sign(public)
    results["timeout"] = "pass"
    results["replug"] = "fail"
    confirm("Unplug the test device.", "unplugged")
    require(json.loads(agent("devices", "--json")) == [], "still plugged in")
    say("Reinsert the same device, wait for recognition, then enter its /dev/hidrawN path:")
    path = input()
    require(capabilities(path) == report["device"], "device capabilities changed")
    pairing, native, _ = inventory()
    require(
        identity == pairing and native["pin_kept_until"] is None,
        "pairing changed or PIN survived replug",
    )
    retry_count(path)
    sign(public)
    results["replug"] = "pass"
    return path


def exercise(path, manual):
    require(
        not any(k in os.environ for k in ("FIDO_DEBUG", "WAYLAND_DEBUG")),
        "disable protocol tracing first",
    )
    instances = Path(os.environ["XDG_RUNTIME_DIR"]) / "skagent"
    require(
        not any(p.parent.name != "conformance" for p in instances.glob("*/control.sock")),
        "stop other instances and their socket units before testing",
    )
    os.environ["SSH_AUTH_SOCK"] = str(instances / "conformance/ssh.sock")
    profile = capabilities(path)
    identity, native, derived = inventory()
    keys = [line.split()[:2] for line in run("ssh-add", "-L").splitlines()]
    require(len(keys) == 2, "expected exactly two test identities")
    (sk,) = [pair for pair in keys if pair[0] == NATIVE]
    check_native(sk[1])
    pq = derived["line"].encode().split()[:2]
    require(pq[0] == b"ssh-mldsa44-ed25519" and pq in keys, "expected ML-DSA-44 test key")
    before = retry_count(path)
    confirm(
        "Dedicated test key only. This loads resident keys and clears this instance's PINs.",
        "test " + path,
    )
    results = dict.fromkeys(SCENARIOS, "not-run")
    report = {"version": 1, "device": profile, "results": results, "observations": {}}
    observed = report["observations"]
    try:
        results["discovery"] = "fail"
        agent("forget")
        require(capabilities(path) == profile and inventory()[0] == identity, "test device changed")
        require(retry_count(path) >= before, "retry count changed before the test")
        say("Enter the correct PIN in the agent prompt. Stop on any error.")
        loaded = json.loads(agent("load", "--json"))
        require(
            loaded["resident_keys"] == 1
            and inventory()[1]["fingerprint"] == native["fingerprint"],
            "resident discovery failed",
        )
        observed["resident_ssh_keys"] = 1
        results["discovery"] = "pass"
        results["verified-presence"] = "fail"
        with tempfile.TemporaryDirectory() as root:
            public = Path(root) / "native.pub"
            public.write_bytes(b" ".join(sk) + b"\n")
            composite = Path(root) / "derived.pub"
            composite.write_bytes(b" ".join(pq) + b"\n")
            signed = flags(sign(public))
            observed.update(up=bool(signed & 1), uv=bool(signed & 4))
            require(observed["up"] and observed["uv"], "signed flags are missing UP or UV")
            results["verified-presence"] = "pass"
            # Neither request is batched or unlocked. Both derivations must
            # reproduce the same pre-enrolled public key and verify independently.
            results["derivation"] = "fail"
            sign(composite)
            sign(composite)
            observed["verified_derivations"] = 2
            results["derivation"] = "pass"
            if manual:
                path = lifecycle(public, identity, report)
            results["retries"] = "fail"
            require(capabilities(path) == profile, "device capabilities changed")
            after = retry_count(path)
            observed["retries"] = (
                "unchanged" if after == before else "reset" if after > before else "decreased"
            )
            require(after >= before, "retry count decreased")
            results["retries"] = "pass"
    except (
        CheckFailed,
        subprocess.SubprocessError,
        OSError,
        ValueError,
        KeyError,
        TypeError,
        IndexError,
    ) as problem:
        report["error"] = (
            "timeout" if isinstance(problem, subprocess.TimeoutExpired) else "check-failed"
        )
        print(json.dumps(report, sort_keys=True))
        raise
    finally:
        agent("forget")
    return report


def compare(left, right):
    require(left["version"] == right["version"] == 1, "unknown report format")
    mismatches = []
    comparable = 0
    for name in SCENARIOS:
        a, b = left["results"][name], right["results"][name]
        if a == b == "pass":
            comparable += 1
            say(f"{name}: both passed")
        elif "not-run" in (a, b) and "fail" not in (a, b):
            say(f"{name}: not compared")
        elif a == b == "unsupported":
            say(f"{name}: unsupported")
        else:
            mismatches.append(name)
    # Differences in advertised firmware/capabilities are useful observations,
    # not grounds for claiming a different firmware failed the same behavior.
    for key in ("firmware", "ctap", "cose", "protocols", "resident", "extensions"):
        if left["device"][key] != right["device"][key]:
            say(f"profile difference: {key}")
    for key in ("resident_ssh_keys", "up", "uv", "verified_derivations"):
        if left["observations"].get(key) != right["observations"].get(key):
            mismatches.append(key)
    require(not mismatches, "different or failed observations: " + ", ".join(mismatches))
    require(comparable, "no shared passing observations")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    test = commands.add_parser("run")
    test.add_argument(
        "device", help="sole dedicated /dev/hidrawN test key (see docs/research/conformance.md)"
    )
    test.add_argument(
        "--manual", action="store_true", help="also cancel, wait out a touch and reinsert the key"
    )
    check = commands.add_parser("compare")
    check.add_argument("files", nargs=2, type=Path)
    args = parser.parse_args()
    if args.action == "compare":
        compare(*(json.loads(path.read_text()) for path in args.files))
    else:
        print(json.dumps(exercise(args.device, args.manual), sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except CheckFailed as error:
        say(str(error))
        sys.exit(1)
    except (
        ValueError,
        KeyError,
        TypeError,
        IndexError,
        OSError,
        EOFError,
        subprocess.SubprocessError,
    ):
        # Never reproduce captured command lines, device strings or replies.
        say("check failed; verify hardware, instance and input")
        sys.exit(1)
