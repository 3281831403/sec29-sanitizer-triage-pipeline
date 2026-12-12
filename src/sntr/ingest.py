"""Intake for the sanitizer report triage export.

One line is four ``::`` separated facts: which binary it belongs to, which function raised it,
its weight and its grade.  A line is taken whole or refused under the first rule it
broke, and a refused line never reaches the ledger.
"""

from __future__ import annotations

import re

from . import Ledger, GRADES

_SCOPE = re.compile(r"^bin-[a-z][a-z0-9]{2,11}$")
_SIGNAL = re.compile(r"^[a-z][a-z0-9_]{2,15}$")


def read(lines, ledger=None):
    """Split raw lines into records; returns ``(records, refused)``."""
    ledger = Ledger() if ledger is None else ledger
    records = []
    refused = {}

    def refuse(code):
        refused[code] = refused.get(code, 0) + 1

    for line in lines:
        ledger.charge(1)
        parts = line.strip().split("::")
        if len(parts) != 4:
            refuse("bad_shape")
            continue
        scope, signal, weight_text, grade = parts
        if not _SCOPE.match(scope):
            refuse("bad_binary")
            continue
        if not _SIGNAL.match(signal):
            refuse("bad_signal")
            continue
        if not weight_text.isdigit():
            refuse("bad_severity")
            continue
        weight = int(weight_text)
        if not 1 <= weight <= 7:
            refuse("bad_severity")
            continue
        if grade not in GRADES:
            refuse("bad_level")
            continue
        ledger.charge(2)
        records.append(
            {
                "id": len(records),
                "binary": scope,
                "function": signal,
                "severity": weight,
                "level": grade,
            }
        )
    return records, refused
