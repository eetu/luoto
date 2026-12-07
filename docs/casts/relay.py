"""Runs a command on a terminal of its own and relays it to vhs's, reading each side as its bytes
come, whatever the other side does. vhs answers a program's terminal queries from the goroutine
that reads its output, and waits there until the answer is read: a burst of them (herdr asks for
all 256 colours at start) fills the program's input, and the recording stops for good, no frame,
no timeout. Here what one side hasn't read yet waits in memory instead.

    python3 -I docs/casts/relay.py umpio open -e platform --with herdr
"""

import fcntl
import os
import pty
import select
import signal
import sys
import termios
import tty


def main() -> int:
    stdin, stdout = sys.stdin.fileno(), sys.stdout.fileno()
    if not os.isatty(stdin):
        os.execvp(sys.argv[1], sys.argv[1:])
    pid, child = pty.fork()
    if pid == 0:
        os.execvp(sys.argv[1], sys.argv[1:])

    def resize(*_: object) -> None:
        size = fcntl.ioctl(stdin, termios.TIOCGWINSZ, b"\0" * 8)
        fcntl.ioctl(child, termios.TIOCSWINSZ, size)

    resize()
    signal.signal(signal.SIGWINCH, resize)
    saved = termios.tcgetattr(stdin)
    tty.setraw(stdin)
    os.set_blocking(child, False)
    os.set_blocking(stdout, False)
    to_child = to_screen = b""
    reads = [stdin, child]
    try:
        while True:
            writes = [f for f, buf in ((child, to_child), (stdout, to_screen)) if buf]
            ready, writable, _ = select.select(reads, writes, [])
            if stdin in ready:
                data = read(stdin)
                if data == b"":
                    reads.remove(stdin)
                to_child += data or b""
            if child in ready:
                data = read(child)
                if data == b"":
                    break
                to_screen += data or b""
            if child in writable:
                to_child = to_child[write(child, to_child) :]
            if stdout in writable:
                to_screen = to_screen[write(stdout, to_screen) :]
    finally:
        os.set_blocking(stdout, True)
        while to_screen:
            to_screen = to_screen[os.write(stdout, to_screen) :]
        termios.tcsetattr(stdin, termios.TCSADRAIN, saved)
    return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])


def read(fd: int) -> bytes | None:
    """What `fd` has; empty once it has ended (a terminal whose other side closed reads EIO),
    `None` when nothing is there after all."""
    try:
        return os.read(fd, 65536)
    except BlockingIOError:
        return None
    except OSError:
        return b""


def write(fd: int, data: bytes) -> int:
    """How much of `data` `fd` took: none when it is full, or gone (its end is then read)."""
    try:
        return os.write(fd, data)
    except BlockingIOError:
        return 0
    except OSError:
        return len(data)


if __name__ == "__main__":
    sys.exit(main())
