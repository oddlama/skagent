"""A fake skagent popup for the VM tests. Logs what it is shown and answers
like a user would, as the files in $SKAGENT_TEST_POPUP_DIR say:

- log: every line received, plus "start" and "exit"
- args: the arguments it was started with
- blind: take the states without saying that they are shown, like a popup
  whose window never appears
- answers: PINs to enter, one line each, used up in order; then pin
- cancel-pin: cancel PIN prompts
- hold-pin: wait with the answer to a PIN prompt while this exists
- cancel-wait: cancel while waiting for a security key to be plugged in
- cancel-touch: cancel while the key waits for a touch
- hold-touch: with cancel-touch, wait with the cancel while this exists
- retry: try again after a touch timeout, else cancel
- linger: give final screens their moment like skagent-pinentry does
  (ui.rs): a state that comes meanwhile is held back and shown after it,
  only the last one held; once the agent closes the input, a held-back
  state that doesn't end a request is dropped, and the popup exits after
  the moment of what it shows

Like skagent-pinentry it leaves at once after it cancelled a state whose
cancel ends the request (all but pair), saying LEAVE; with requests in
line it says CANCEL and stays for the next one.

What it does is also written to stderr, which is the agent's journal: the
events of a test, in the order they happened.
"""

import json
import os
import select
import sys
import time

directory = os.environ["SKAGENT_TEST_POPUP_DIR"]

# skagent-pinentry's moments (screen.rs): a failure the user has to act on
# stays, and holds nothing back.
SIGNED_FOR = 0.9
GRANTED_FOR = 4.0
FAILED_FOR = 5.0
TO_ACT_ON = {
    "no-credential",
    "other-security-key",
    "answer-changed",
    "tpm-other-key",
    "batch-used-up",
    "tpm-unavailable",
    "boot-state-changed",
}
# What a request shows last (skagent_popup::State::ends_request).
FINAL = {"signed", "loaded", "replug", "locked", "new-pin", "failed"}


def ends_request(state):
    """Whether `state` is the last its request shows: a replug the agent
    waits for (with a wait) goes on."""
    if state["name"] == "replug":
        return state.get("wait") is None
    return state["name"] in FINAL


def path(name):
    return os.path.join(directory, name)


def log(line):
    with open(path("log"), "a") as file:
        file.write(line + "\n")


def event(text):
    sys.stderr.write(f"fake-popup: {text}\n")
    sys.stderr.flush()


def say(line):
    try:
        sys.stdout.write(line + "\n")
        sys.stdout.flush()
    except BrokenPipeError:
        # The agent stopped reading: an answer to a request that is over.
        event(f"not heard: {line.split(' ', 2)[0]}")


def escaped(pin):
    return pin.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def next_pin():
    try:
        with open(path("answers")) as file:
            answers = file.read().splitlines()
    except FileNotFoundError:
        answers = []
    if answers:
        with open(path("answers"), "w") as file:
            file.write("".join(answer + "\n" for answer in answers[1:]))
        return answers[0]
    with open(path("pin")) as file:
        return file.read().strip()


def moment(state):
    """How long a screen of `state` holds what follows back, in seconds."""
    name = state["name"]
    if name == "signed":
        return GRANTED_FOR if state.get("grant") else SIGNED_FOR
    if name == "loaded":
        return SIGNED_FOR
    if name == "failed" and state.get("reason") not in TO_ACT_ON:
        return FAILED_FOR
    return 0.0


class Popup:
    def __init__(self):
        self.lingering = os.path.exists(path("linger"))
        # Until when the screen shown has its moment.
        self.until = 0.0
        # The state held back meanwhile: (seq, state).
        self.pending = None
        # The PIN prompt whose answer waits for hold-pin to go.
        self.held_pin = None
        # The touch whose cancel waits for hold-touch to go.
        self.held_touch = None
        self.ended = False
        self.left = False
        # The requests in line, as the agent last said.
        self.waiting = []

    def cancel(self, seq, name):
        if name != "pair" and not self.waiting:
            say(f"LEAVE {seq}")
            event(f"cancelled seq={seq}")
            event("the request ended: leaving")
            self.left = True
            return
        say(f"CANCEL {seq}")
        event(f"cancelled seq={seq}")
        if name != "pair":
            event("the request ended: staying for the requests in line")

    def receive(self, line):
        if self.left:
            return
        log(line)
        message = json.loads(line)
        if message["type"] in ("show", "queue"):
            self.waiting = message["waiting"]
        if message["type"] != "show":
            return
        seq = message["seq"]
        state = message["state"]
        event(f"received seq={seq} state={state['name']}")
        if self.lingering and time.monotonic() < self.until:
            if self.pending is not None:
                event(f"dropped seq={self.pending[0]}: another one came")
            self.pending = (seq, state)
            event(f"held back seq={seq}")
            return
        self.show(seq, state)

    def show(self, seq, state):
        name = state["name"]
        if os.path.exists(path("blind")):
            return
        if self.lingering:
            self.until = time.monotonic() + moment(state)
        say(f"SHOWN {seq}")
        event(f"shown seq={seq} state={name}")
        if name in ("pin", "load-pin"):
            if os.path.exists(path("hold-pin")):
                self.held_pin = seq
            else:
                self.answer_pin(seq)
        elif name == "touch" and os.path.exists(path("cancel-touch")):
            if os.path.exists(path("hold-touch")):
                self.held_touch = seq
            else:
                self.cancel(seq, name)
        elif name in ("no-key", "wrong-key", "any-key"):
            if os.path.exists(path("cancel-wait")):
                self.cancel(seq, name)
        elif name == "timeout":
            if os.path.exists(path("retry")):
                say(f"RETRY {seq}")
            else:
                self.cancel(seq, name)

    def answer_pin(self, seq):
        if os.path.exists(path("cancel-pin")):
            self.cancel(seq, "pin")
        else:
            say(f"PIN {seq} {escaped(next_pin())}")
            event(f"answered seq={seq}")

    def end(self):
        self.ended = True
        event("no more requests")
        if self.pending is not None and not ends_request(self.pending[1]):
            event(f"dropped seq={self.pending[0]}: its request ended")
            self.pending = None

    def tick(self):
        """What is due now. Returns whether the popup is done."""
        if self.left:
            return True
        now = time.monotonic()
        if self.held_pin is not None and not os.path.exists(path("hold-pin")):
            self.answer_pin(self.held_pin)
            self.held_pin = None
        held_touch = self.held_touch is not None
        if held_touch and not os.path.exists(path("hold-touch")):
            self.cancel(self.held_touch, "touch")
            self.held_touch = None
            return self.left
        if self.pending is not None and now >= self.until:
            seq, state = self.pending
            self.pending = None
            self.show(seq, state)
            return False
        return self.ended and self.pending is None and now >= self.until

    def timeout(self):
        """How long reading may wait before something is due, if it is."""
        waits = []
        if self.held_pin is not None or self.held_touch is not None:
            waits.append(0.1)
        if self.pending is not None or self.ended:
            waits.append(max(0.0, self.until - time.monotonic()))
        return min(waits) if waits else None


with open(path("args"), "w") as file:
    file.write(" ".join(sys.argv[1:]) + "\n")
log("start")
event("started")
say("READY 5")
popup = Popup()
buffered = b""
while not popup.tick():
    if popup.ended:
        time.sleep(popup.timeout() or 0.0)
        continue
    readable, _, _ = select.select([0], [], [], popup.timeout())
    if not readable:
        continue
    chunk = os.read(0, 65536)
    if not chunk:
        popup.end()
        continue
    buffered += chunk
    *lines, buffered = buffered.split(b"\n")
    for line in lines:
        popup.receive(line.decode())
log("exit")
event("exited")
