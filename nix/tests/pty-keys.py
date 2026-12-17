"""Runs a command on a terminal of its own and answers its questions with
keys: once TEXT appears, KEYS are typed, pair by pair, and then the command
runs to its end. KEYS are written as Python strings: "\\r" is Enter,
"\\x1b[B" the down arrow, "\\x03" Ctrl-C.

usage: pty-keys [TEXT KEYS]... -- COMMAND...

What the command wrote to the terminal is printed as it wrote it; the exit
status is the command's.
"""

import codecs
import sys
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
for text, keys in zip(pairs[0::2], pairs[1::2]):
    child.expect_exact(text)
    # Until the command reads keys in raw mode.
    time.sleep(0.5)
    child.send(codecs.decode(keys, "unicode_escape"))
child.expect(pexpect.EOF)
child.close()
sys.exit(child.exitstatus if child.exitstatus is not None else 1)
