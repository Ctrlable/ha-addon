"""Compare an installed version with the Store's (no Ctrlable Pro imports).

An update is offered only when the Store's version is newer: an appliance
running a newer build (a test copy, say) is not "updated" to an older one.
"""
from __future__ import annotations

import re

_REL = re.compile(r"^v?(\d+(?:\.\d+)*)(.*)$", re.I)


def _key(version: str):
    """'5.27.0' -> ((5, 27, 0), 1, ''); a pre-release ('1.3.0b1') sorts
    below its release. None if it isn't a version we can read."""
    m = _REL.match(str(version).strip())
    if not m:
        return None
    nums = [int(x) for x in m.group(1).split(".")]
    while len(nums) > 1 and nums[-1] == 0:
        nums.pop()
    rest = m.group(2).lstrip(".-+")
    return tuple(nums), (0 if rest else 1), rest


def compare(a: str, b: str) -> int | None:
    """-1 / 0 / 1, or None if either can't be read."""
    ka, kb = _key(a), _key(b)
    if ka is None or kb is None:
        return None
    return (ka > kb) - (ka < kb)


def update_available(installed: str | None, latest: str) -> bool:
    if not installed:
        return False
    c = compare(installed, latest)
    return installed != latest if c is None else c < 0


def ahead(installed: str | None, latest: str) -> bool:
    """Installed is newer than anything the Store offers."""
    return bool(installed) and compare(installed, latest) == 1
