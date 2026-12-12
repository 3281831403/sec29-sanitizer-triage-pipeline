"""Question screening and row assembly.

A question names one binary, one grade, a floor on hits and a cap on rows.  Screening is
strict: exactly those four keys, the binary shaped like the grammar, a known grade, a
floor inside the documented span and a cap inside its own.  A refused question is not
a hunt and moves nothing.

Only lines of the named grade count.  The hits column is how many of them a function
carries, the peak column is the largest weight among them, the share column is the
same count in permille of that binary's lines of that grade, rows below the floor are
dropped, and the rest come out by hits, then peak, then name.
"""

from __future__ import annotations

import re

from . import Ledger, SLOT, GRADES

_SCOPE = re.compile(r"^bin-[a-z][a-z0-9]{2,11}$")

_SPEC_KEYS = frozenset(("binary", "level", "floor", "limit"))


def valid(spec):
    """Return ``(ok, reason)`` for a question."""
    if not isinstance(spec, dict):
        return False, "spec_shape"
    if set(spec) != _SPEC_KEYS:
        return False, "spec_keys"
    scope = spec["binary"]
    if not isinstance(scope, str) or not _SCOPE.match(scope):
        return False, "spec_binary"
    grade = spec["level"]
    if not isinstance(grade, str) or grade not in GRADES:
        return False, "spec_level"
    floor = spec["floor"]
    if isinstance(floor, bool) or not isinstance(floor, int) or not 0 <= floor <= 12:
        return False, "spec_floor"
    limit = spec["limit"]
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 16:
        return False, "spec_limit"
    return True, ""


def run(index, shelf, spec, ledger=None):
    """Assemble the rows for an already screened question."""
    ledger = Ledger() if ledger is None else ledger
    scope = spec["binary"]
    grade = spec["level"]
    floor = spec["floor"]
    limit = spec["limit"]
    key = (scope, grade, floor, limit)
    ready = shelf.fetch(key)
    if ready is not None:
        return ready
    position = SLOT[grade]
    peak_offset = len(GRADES)
    slot = index["cells"].get(scope)
    total = 0
    if slot is not None:
        total = index["totals"][scope][position]
        # A function only appears once it carries at least one line of the
        # asked grade; the floor trims on top of that.
        seen = [
            (signal, cell[position], cell[peak_offset + position])
            for signal, cell in slot.items()
            if cell[position] >= floor and cell[position] > 0
        ]
    else:
        seen = []
    ledger.charge(len(seen))
    rows = [
        {
            "function": signal,
            "hits": hits,
            "peak": peak,
            "share": 0 if total == 0 else hits * 1000 // total,
        }
        for signal, hits, peak in seen
    ]
    rows.sort(key=lambda row: (-row["hits"], -row["peak"], row["function"]))
    rows = rows[:limit]
    shelf.keep(key, rows)
    return rows
