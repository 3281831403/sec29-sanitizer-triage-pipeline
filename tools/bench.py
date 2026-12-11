"""Print every counted target beside its limit for this repository.

Usage, from the repository root::

    python tools/bench.py

The batch is generated here, so a reading moves only when the implementation
moves.  One line per target: value, comparison, limit, verdict.  The last line
repeats the readings as JSON.
"""

from __future__ import annotations

import gc
import json
import random
import re
import sys
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from sntr import GRADES, Ledger, cache, index, pipeline, query  # noqa: E402

CORPUS = 280
BAD = 16
QUERIES = 18
CAPACITY = 5

LARGE_CORPUS = 2800
LARGE_BAD = 160
LARGE_QUERIES = 180

ACCEPTED = CORPUS - BAD
LARGE_ACCEPTED = LARGE_CORPUS - LARGE_BAD

SCOPES = (
    "bin-libpng",
    "bin-openssl",
    "bin-curl",
    "bin-zlib",
    "bin-libjpeg",
    "bin-sqlite3",
    "bin-libxml2",
    "bin-expat",
    "bin-libtiff",
    "bin-ffmpeg",
    "bin-libavc",
    "bin-harfbuzz",
    "bin-freetype",
    "bin-libssh2",
    "bin-protobuf",
    "bin-openjpeg",
    "bin-grpcurl",
    "bin-redwg",
    "bin-libwebp",
    "bin-opus",
)
SIGNALS = (
    "inflate_chunk",
    "png_read_idat",
    "ssl3_read_bytes",
    "memcpy_fast",
    "deflate_block",
    "jpeg_idct",
    "tiff_strip",
    "x509_parse",
)
FLOORS = (0, 1, 2, 3, 5)
LIMITS = (1, 2, 3, 5, 8)
CAPACITIES = (0, 1, 2, 5)

EXPECTED_FIELDS = {
    "accepted",
    "rejected",
    "reject_reasons",
    "records",
    "binaries",
    "functions",
    "requests",
    "served",
    "memo_hits",
    "memo_misses",
    "grade_split",
    "top_binaries",
    "version",
}

_SCOPE_RE = re.compile("^bin-[a-z][a-z0-9]{2,11}$")
_SIGNAL_RE = re.compile("^[a-z][a-z0-9_]{2,15}$")


def make_lines(seed, n):
    """Deterministic export for the checks: binaries first, then a seeded spread."""
    rng = random.Random(seed)
    other = [name for name in GRADES if name != "error"]
    out = []
    for position in range(n):
        if position < len(SCOPES):
            scope = SCOPES[position]
        else:
            scope = rng.choice(SCOPES)
        signal = rng.choice(SIGNALS)
        grade = "error" if rng.random() < 0.55 else rng.choice(other)
        out.append("::".join([
            scope,
            signal,
            str(rng.randint(1, 7)),
            grade,
        ]))
    return out


def bad_lines():
    """Sixteen broken findings, spread over the five refusal codes."""
    return [
        "only::three::parts",
        "bin-libpng::inflate_chunk::5::error::extra",
        "bin-libpng::inflate_chunk::5",
        "BIN-libpng::inflate_chunk::5::error",
        "bin-1libpng::inflate_chunk::5::error",
        "bin-libpngtoolong::inflate_chunk::5::error",
        "bin-libpng::Inflate_chunk::5::error",
        "bin-libpng::inflate.chunk::5::error",
        "bin-libpng::inflate chunk::5::error",
        "bin-libpng::inflate_chunk::0::error",
        "bin-libpng::inflate_chunk::8::error",
        "bin-libpng::inflate_chunk::x::error",
        "bin-libpng::inflate_chunk::-1::error",
        "bin-libpng::inflate_chunk::5::ERROR",
        "bin-libpng::inflate_chunk::5::warning",
        "bin-libpng::inflate_chunk::5::err",
    ]


def malformed_24():
    """Twenty four broken lines spread over the five refusal codes."""
    return [
        "only::three::parts",
        "bin-libpng::inflate_chunk::5",
        "bin-libpng::inflate_chunk::5::error::extra",
        "",
        "   ",
        "just-one-field",
        "BIN-libpng::inflate_chunk::5::error",
        "bin-1libpng::inflate_chunk::5::error",
        "bin_libpng::inflate_chunk::5::error",
        "bin-libpngtoolong::inflate_chunk::5::error",
        "bin-libpng-x::inflate_chunk::5::error",
        "bin-libpng::Inflate_chunk::5::error",
        "bin-libpng::inflate.chunk::5::error",
        "bin-libpng::inflate chunk::5::error",
        "bin-libpng::inflate_chunk::0::error",
        "bin-libpng::inflate_chunk::8::error",
        "bin-libpng::inflate_chunk::x::error",
        "bin-libpng::inflate_chunk::-1::error",
        "bin-libpng::inflate_chunk:: 5::error",
        "bin-libpng::inflate_chunk::5::ERROR",
        "bin-libpng::inflate_chunk::5::warning",
        "bin-libpng::inflate_chunk::5::err",
        "bin-libpng::inflate_chunk::5::",
        "bin-libpng::inflate_chunk::5::errors",
    ]


def batch_with_rejects(seed, total, bad):
    good = make_lines(seed, total - bad)
    half = len(good) // 2
    noisy = bad_lines() * (bad // len(bad_lines()))
    return good[:half] + noisy + good[half:]


def parse_reference(lines):
    """Independent reading of a batch, used as ground truth."""
    records = []
    for line in lines:
        parts = line.strip().split("::")
        if len(parts) != 4:
            continue
        scope, signal, weight_text, grade = parts
        if not _SCOPE_RE.match(scope):
            continue
        if not _SIGNAL_RE.match(signal):
            continue
        if not weight_text.isdigit():
            continue
        weight = int(weight_text)
        if not 1 <= weight <= 7:
            continue
        if grade not in GRADES:
            continue
        records.append(
            {
                "id": len(records),
                "binary": scope,
                "function": signal,
                "severity": weight,
                "level": grade,
            }
        )
    return records


def reference_rows(records, spec):
    """Independent answer to one question, from records only."""
    hits = {}
    peaks = {}
    for record in records:
        if record["binary"] != spec["binary"]:
            continue
        if record["level"] != spec["level"]:
            continue
        signal = record["function"]
        hits[signal] = hits.get(signal, 0) + 1
        if record["severity"] > peaks.get(signal, 0):
            peaks[signal] = record["severity"]
    total = sum(hits.values())
    rows = [
        {
            "function": signal,
            "hits": count,
            "peak": peaks[signal],
            "share": 0 if total == 0 else count * 1000 // total,
        }
        for signal, count in hits.items()
        if count >= spec["floor"]
    ]
    rows.sort(key=lambda row: (-row["hits"], -row["peak"], row["function"]))
    return rows[: spec["limit"]]


def spec_at(scope, grade, floor, limit):
    return {"binary": scope, "level": grade, "floor": floor, "limit": limit}


def make_specs(seed, n, limit=None):
    rng = random.Random(seed)
    out = []
    for _ in range(n):
        out.append(spec_at(rng.choice(SCOPES), rng.choice(GRADES), rng.choice(FLOORS),
                           limit if limit is not None else rng.choice(LIMITS)))
    return out


def f1(got, want):
    got_items = {row["function"] for row in got}
    want_items = {row["function"] for row in want}
    if not want_items:
        return 1.0 if not got_items else 0.0
    if not got_items:
        return 0.0
    common = len(got_items & want_items)
    if not common:
        return 0.0
    precision = common / len(got_items)
    recall = common / len(want_items)
    return 2 * precision * recall / (precision + recall)


BAD_SPECS = [
    "not a question",
    None,
    9,
    {},
    {"binary": SCOPES[0], "floor": 1, "limit": 3},
    {"binary": SCOPES[0], "level": "error", "floor": 1, "limit": 3, "hits": 1},
    {"binary": "", "level": "error", "floor": 1, "limit": 3},
    {"binary": "error", "floor": 1, "limit": 3},
    {"binary": SCOPES[0].upper(), "level": "error", "floor": 1, "limit": 3},
    {"binary": SCOPES[0], "level": "error", "floor": -1, "limit": 3},
    {"binary": SCOPES[0], "level": "error", "floor": 12 + 1, "limit": 3},
    {"binary": SCOPES[0], "level": "error", "floor": 1, "limit": 0},
    {"binary": SCOPES[0], "level": "error", "floor": 1, "limit": 16 + 1},
    {"binary": SCOPES[0], "level": True, "floor": 1, "limit": 3},
    {"binary": SCOPES[0], "level": "error", "floor": True, "limit": 3},
    {"binary": SCOPES[0], "level": "error", "floor": 1, "limit": True},
]



def readings():
    out = []
    lines = batch_with_rejects(21, CORPUS, BAD)
    reference = parse_reference(lines)

    ledger = Ledger()
    state = pipeline.open_batch(lines, capacity=CAPACITY, ledger=ledger)
    out.append(("intake units", ledger.units, "<=", 1422))
    report = pipeline.summary(state)
    out.append(("accepted lines", report["accepted"], "==", ACCEPTED))
    out.append(("rejected lines", report["rejected"], "==", BAD))
    out.append(("summary keys", len(report), "==", len(EXPECTED_FIELDS)))
    data = index.serialize(state["index"])
    out.append(("payload bytes", len(data), "<=", 4340))
    out.append(("same payload", 1 if index.serialize(state["index"]) == data else 0, "==", 1))

    asked = pipeline.open_batch(lines, capacity=CAPACITY)
    scores = []
    for spec in make_specs(31, QUERIES):
        scores.append(f1(pipeline.ask(asked, spec)["rows"], reference_rows(reference, spec)))
    out.append(("mean overlap", round(sum(scores) / len(scores), 4), ">=", 0.95))
    out.append(("question units", asked["ledger"].units, "<=", 121))

    tight = pipeline.open_batch(lines, capacity=CAPACITY)
    tight_scores = []
    for spec in make_specs(32, QUERIES, limit=1):
        tight_scores.append(f1(pipeline.ask(tight, spec)["rows"], reference_rows(reference, spec)))
    out.append(("narrow units", tight["ledger"].units, "<=", 123))
    out.append(("narrow overlap", round(sum(tight_scores) / len(tight_scores), 4), ">=", 0.95))

    warm = pipeline.open_batch(lines, capacity=CAPACITY)
    warm_specs = [spec_at(SCOPES[i % 3], "error", FLOORS[i % len(FLOORS)], 5)
                  for i in range(max(1, CAPACITY - 1))]
    before = warm["ledger"].units
    first = [pipeline.ask(warm, spec)["rows"] for spec in warm_specs]
    first_cost = warm["ledger"].units - before
    before = warm["ledger"].units
    second = [pipeline.ask(warm, spec)["rows"] for spec in warm_specs]
    second_cost = warm["ledger"].units - before
    out.append(("warm ratio", round(0.0 if not first_cost else second_cost / first_cost, 3),
                "<=", 0.05))
    wrong = sum(
        1 for spec, rows in zip(warm_specs, second)
        if rows != reference_rows(reference, spec)
    )
    out.append(("warm mismatch", wrong + (0 if first == second else 1), "==", 0))

    large_lines = batch_with_rejects(71, LARGE_CORPUS, LARGE_BAD)
    large_reference = parse_reference(large_lines)
    large = pipeline.open_batch(large_lines, capacity=CAPACITY)
    large_scores = []
    for spec in make_specs(201, LARGE_QUERIES):
        large_scores.append(
            f1(pipeline.ask(large, spec)["rows"], reference_rows(large_reference, spec))
        )
    out.append(("tenfold overlap", round(sum(large_scores) / len(large_scores), 4), ">=", 0.95))
    out.append(("tenfold units", large["ledger"].units, "<=", 1496))

    large_ledger = Ledger()
    large_state = pipeline.open_batch(large_lines, capacity=CAPACITY, ledger=large_ledger)
    out.append(("tenfold intake", large_ledger.units, "<=", 11613))
    out.append(("tenfold accepted", pipeline.summary(large_state)["accepted"], "==", LARGE_ACCEPTED))

    memory_lines = batch_with_rejects(72, LARGE_CORPUS, LARGE_BAD)
    gc.collect()
    tracemalloc.start()
    memory_state = pipeline.open_batch(memory_lines, capacity=CAPACITY)
    for spec in make_specs(202, 100):
        pipeline.ask(memory_state, spec)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    out.append(("tenfold peak", peak, "<=", 1201660))

    faulty = pipeline.open_batch(bad_lines())
    out.append(("faulty refused", pipeline.summary(faulty)["rejected"], "==", BAD))

    probe = pipeline.open_batch(make_lines(23, 80), capacity=CAPACITY)
    leaked = 0
    for spec in BAD_SPECS[:12]:
        try:
            answer = pipeline.ask(probe, spec)
            if answer.get("ok"):
                leaked += 1
        except Exception:
            leaked += 1
    out.append(("invalid accepted", leaked, "==", 0))

    one = pipeline.open_batch(make_lines(24, CORPUS), capacity=CAPACITY)
    two = pipeline.open_batch(make_lines(24, CORPUS), capacity=CAPACITY)
    out.append(("same summary", 1 if pipeline.text(one) == pipeline.text(two) else 0, "==", 1))

    restored = index.deserialize(data)
    mismatch = 0
    for spec in make_specs(33, 6):
        if query.run(restored, cache.Shelf(4), spec) != reference_rows(reference, spec):
            mismatch += 1
    out.append(("roundtrip mismatch", mismatch, "==", 0))
    return out


def main():
    print("%-22s %14s   %-12s %s" % ("target", "value", "threshold", "verdict"))
    failures = 0
    try:
        measured = readings()
    except Exception as exc:  # pragma: no cover - a shipped build may raise
        print("measurement failed: %r" % (exc,))
        return 1
    metrics = {}
    for name, value, op, limit in measured:
        if op == "<=":
            ok = value <= limit
        elif op == ">=":
            ok = value >= limit
        else:
            ok = value == limit
        failures += 0 if ok else 1
        metrics[name] = value
        print("%-22s %14s   %-12s %s" % (name, value, op + " " + str(limit), "PASS" if ok else "FAIL"))
    print("\n%d/%d targets met" % (len(measured) - failures, len(measured)))
    print("METRICS " + json.dumps(metrics, sort_keys=True))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
