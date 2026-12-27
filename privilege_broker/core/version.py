"""The version of the installed package, for the service and for its clients.

This module needs only the standard library, so the worker and the bridge can use it.
"""

from __future__ import annotations

import re
from functools import cache
from importlib.metadata import version

#: Shown when the package metadata gives no usable version.
UNKNOWN_VERSION = "unknown"
#: Such a text needs no escape in HTML, in a label of the metrics or in a header.
_PLAIN = re.compile(r"[0-9A-Za-z.+!_-]{1,64}")


@cache
def package_version() -> str:
    """Return the version of the installed package. It is read only once.

    No reply without authentication can contain it.
    """
    try:
        found = version("privilege-broker")
    except Exception:  # Missing or damaged metadata must not stop a start.
        return UNKNOWN_VERSION
    return found if isinstance(found, str) and _PLAIN.fullmatch(found) else UNKNOWN_VERSION
