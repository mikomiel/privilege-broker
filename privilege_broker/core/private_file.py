"""Read a secret from a file that only this account, or root for this account, can have written."""

from __future__ import annotations

import os
import re
import stat
import struct
from contextlib import suppress

_MAX_BYTES = 4096


def _open(path: str, flags: int) -> int:
    # Without O_NONBLOCK, a FIFO without a writer would stop the process here.
    return os.open(path, flags | os.O_NONBLOCK | os.O_NOCTTY)


def _is_credential(descriptor: int, state: os.stat_result) -> bool:
    """Return if root has the file and the ACL permits only this account to read it.

    systemd makes this form for ``LoadCredential`` of a service with ``User=``. The mode then shows the mask of
    the ACL as access for the group: 0440.
    """
    if (state.st_uid, stat.S_IMODE(state.st_mode)) != (0, 0o440):
        return False
    # Version 2, and then a tag, the access (4 is read) and the account of each entry, from linux/posix_acl_xattr.h:
    # owner, this account, group, mask and others. 0xFFFFFFFF is for an entry without a name.
    none, user = 0xFFFFFFFF, os.geteuid()
    permitted = struct.pack("<I" + "HHI" * 5, 2, 1, 4, none, 2, 4, user, 4, 0, none, 16, 4, none, 32, 0, none)
    with suppress(OSError):
        return os.getxattr(descriptor, "system.posix_acl_access") == permitted
    return False


def read_private_file(path: str) -> str:
    """Return the ASCII text of a private regular file without one line end at its end.

    A symbolic link is followed, because a secret manager can make one. All checks are on the open file,
    so a change of the path cannot come between the check and the read. ``OSError`` comes from the system
    and can have the path in its text. A ``ValueError`` names neither the path nor the content.
    """
    with open(path, "rb", opener=_open) as file:
        state = os.fstat(file.fileno())
        mode = stat.S_IMODE(state.st_mode)
        if not stat.S_ISREG(state.st_mode):
            raise ValueError("it is not a regular file")
        if not _is_credential(file.fileno(), state):
            if mode & 0o077:
                raise ValueError("group or others have access to the file; use mode 0400 or 0600")
            if state.st_uid != os.geteuid() and (state.st_uid, mode) != (0, 0o400):
                raise ValueError("the file must belong to this account, or to root with mode 0400")
        # The size of the state can be old: the file can grow.
        content = file.read(_MAX_BYTES + 1)
    if len(content) > _MAX_BYTES:
        raise ValueError(f"the file has more than {_MAX_BYTES} bytes")
    if not content.isascii():
        raise ValueError("the file is not ASCII text")
    return re.sub(r"\r?\n\Z", "", content.decode("ascii"))
