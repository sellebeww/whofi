"""Run the interactive dashboard in a pseudo-terminal and check what the terminal receives."""
import os
import pty
import re
import select
import sys
import tempfile
import time

FRAME = b"\x1b[2J\x1b[H"
VIEWS = [("Protocol Breakdown", b"2"), ("OBSERVED HOSTS", b"3"), ("TRAFFIC ANALYSIS", b"4"),
         ("ANOMALY ALERTS", b"5"), ("REPORTS & EXPORTS", b"6"), ("ACTIVE CONFIGURATION", b"q")]

options = sys.argv[2:]

with tempfile.TemporaryDirectory() as out:
    pid, fd = pty.fork()
    if pid == 0:
        os.environ["TERM"] = "xterm-256color"
        os.execv(sys.argv[1], [sys.argv[1], "--simulate", "mixed", "--seed", "42",
                               "--duration", "30", "--output", out, *options])

    raw = b""
    pending = list(VIEWS)
    deadline = time.monotonic() + 25
    while time.monotonic() < deadline:
        # Move on only after the current view was drawn, so slow builds do not skip one.
        if pending and pending[0][0].encode() in raw:
            os.write(fd, pending.pop(0)[1])
        if select.select([fd], [], [], 0.05)[0]:
            try:
                data = os.read(fd, 65536)
            except OSError:  # Linux reports EIO when the child closes the terminal
                break
            if not data:
                break
            raw += data
    else:
        os.kill(pid, 9)
    status = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])

assert status == 0, f"dashboard exited with {status}"
assert not pending, f"view not rendered: {pending[0][0]}"
assert not re.search(rb"(?<!\r)\n", raw), "line feed without carriage return: rows would drift right"
assert raw.rfind(b"\x1b[?7h") > raw.rfind(b"\x1b[?7l") >= 0, "line wrapping was not restored"

# Every row that opens a box side must also close it at the last column.
frames = raw.split(FRAME)[1:-1]
side = "|" if options else "║"
if options:
    assert all(frame.isascii() for frame in frames), "--ascii drew non-ASCII characters"
for frame in frames:
    for row in frame.decode().split("\r\n"):
        text = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", row)
        if text.startswith(side):
            assert row.endswith("\x1b[80G" + side), f"row has no right border: {text!r}"
