"""Sanitizer triage ledger.

Stages exchange plain dicts; these shapes are the frozen contract:

    Record = {"id": int, "binary": str, "function": str, "severity": int,
              "level": str}
    Row    = {"function": str, "hits": int, "peak": int, "share": int}
    Spec   = {"binary": str, "level": str, "floor": int, "limit": int}

One line is a finding the triage desk wrote: which binary's report carried it,
which function it points at, how severe the finding is (one to seven), and
whether the desk filed it as an error, a warning or an infobox.

Every stage charges abstract work units for what it touches.  A caller may hand
in a :class:`Ledger`; without one the stage keeps a throw-away counter, so two
passes over one batch read the same.
"""

from __future__ import annotations

__all__ = ["Ledger", "SLOT", "GRADES", "__version__"]

__version__ = "1"

GRADES = (("error", "warn", "info"))

SLOT = {name: position for position, name in enumerate(GRADES)}


class Ledger:
    """Counts abstract work units charged by the stages that touch a line."""

    __slots__ = ("units",)

    def __init__(self):
        self.units = 0

    def charge(self, amount=1):
        amount = int(amount)
        if amount > 0:
            self.units += amount

    def reset(self):
        self.units = 0

    def __repr__(self):  # pragma: no cover - debugging aid
        return "Ledger(units=%d)" % self.units
