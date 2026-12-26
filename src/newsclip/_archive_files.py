"""Read or lock archive files outside the process that owns SQLite connections.

Closing *any* descriptor for a database or shared-memory file drops this
process's POSIX locks on it, including locks held by unrelated SQLite handles.
"""

import fcntl
import os
import shutil
import stat
import sys
from contextlib import ExitStack
from pathlib import Path


def main() -> None:
    mode, *names = sys.argv[1:]
    with ExitStack() as handles:
        for name in names:
            path = Path(name)
            flags = os.O_RDWR if mode == "lock" else os.O_RDONLY
            fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)
            source = handles.enter_context(os.fdopen(fd, "rb"))
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError("expected regular archive file")
            if mode == "lock":
                fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            else:
                with (Path(mode) / path.name).open("xb") as destination:
                    shutil.copyfileobj(source, destination)
        if mode == "lock":
            print("locked", flush=True)
            sys.stdin.buffer.read(1)  # Release on parent exit, including crashes.


if __name__ == "__main__":
    os.umask(0o077)
    main()
