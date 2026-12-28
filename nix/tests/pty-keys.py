"""Runs a command on a terminal of its own and answers its questions with
keys: once TEXT appears, KEYS are typed, pair by pair, and then the command
runs to its end. KEYS are written as Python strings: "\\r" is Enter,
"\\x1b[B" the down arrow, "\\x03" Ctrl-C.

usage: pty-keys [TEXT KEYS]... -- COMMAND...

With PTY_KEYS_HOLD_TEXT and PTY_KEYS_HOLD_FILE set, the answer to that
text waits: FILE.waiting is made once the text shows, and the keys are
typed once FILE exists, so that a test changes the world meanwhile.

What the command wrote to the terminal is printed as it wrote it; the exit
status is the command's.
"""

import codecs
import os
import sys
import termios
import time

import pexpect

split = sys.argv.index("--")
pairs = sys.argv[1:split]
command = sys.argv[split + 1:]

# Wide, so that no question wraps.
child = pexpect.spawn(
    command[0],
    command[1:],
    encoding="utf-8",
    timeout=90,
    dimensions=(50, 250),
)
child.logfile_read = sys.stdout
hold_text = os.environ.get("PTY_KEYS_HOLD_TEXT")
hold_file = os.environ.get("PTY_KEYS_HOLD_FILE")
for text, keys in zip(pairs[0::2], pairs[1::2]):
    child.expect_exact(text)
    if hold_file and text == hold_text:
        open(hold_file + ".waiting", "w").close()
        for _ in range(900):
            if os.path.exists(hold_file):
                break
            time.sleep(0.1)
    # The question is drawn before console switches the tty to raw mode.
    # Wait for the switch itself; an early Ctrl-C kills the wizard instead.
    deadline = time.monotonic() + child.timeout
    while termios.tcgetattr(child.child_fd)[3] & termios.ICANON:
        if time.monotonic() >= deadline:
            sys.exit(f"terminal not in raw mode after {text}")
        time.sleep(0.01)
    child.send(codecs.decode(keys, "unicode_escape"))
child.expect(pexpect.EOF)
child.close()
sys.exit(child.exitstatus if child.exitstatus is not None else 1)
