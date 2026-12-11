"""Public checks for the sanitizer report triage ledger.

The export is generated deterministically, so a failure is reproducible.  These
checks pin the contract the counted targets rest on: what a batch reports about
itself, what a row looks like, how the floor and the cap trim a row list, and that a
broken line never reaches the ledger.
"""

from __future__ import annotations

import json
import random
import re

from sntr import GRADES, pipeline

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



def test_batch_reports_taken_and_refused():
    lines = make_lines(11, 48) + bad_lines()
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert report["accepted"] == 48
    assert report["rejected"] == BAD
    assert report["records"] == 48
    assert sum(report["reject_reasons"].values()) == BAD


def test_row_shape_and_ranking():
    lines = make_lines(12, 240)
    reference = parse_reference(lines)
    state = pipeline.open_batch(lines)
    spec = spec_at(SCOPES[0], "error", 1, 5)
    answer = pipeline.ask(state, spec)
    assert answer["ok"] is True
    rows = answer["rows"]
    assert isinstance(rows, list)
    assert rows
    assert len(rows) <= 5
    for row in rows:
        assert set(row) == {"function", "hits", "peak", "share"}
        assert isinstance(row["hits"], int) and not isinstance(row["hits"], bool)
        assert isinstance(row["peak"], int)
        assert isinstance(row["share"], int)
        assert row["hits"] >= 1
        assert row["peak"] >= 1
        assert 0 <= row["share"] <= 1000
    assert [(row["function"], row["hits"], row["peak"], row["share"]) for row in rows] == [
        (row["function"], row["hits"], row["peak"], row["share"]) for row in reference_rows(reference, spec)
    ]
    order = [(-row["hits"], -row["peak"], row["function"]) for row in rows]
    assert order == sorted(order)


def test_floor_and_limit_trim_the_row_list():
    lines = make_lines(13, 200)
    reference = parse_reference(lines)
    state = pipeline.open_batch(lines)
    for floor in FLOORS:
        spec = spec_at(SCOPES[1], "error", floor, 16)
        got = pipeline.ask(state, spec)["rows"]
        assert got == reference_rows(reference, spec), floor
        assert all(row["hits"] >= floor for row in got), floor


def test_refused_lines_stay_out_of_the_ledger():
    good = make_lines(14, 32)
    lines = good[:16] + bad_lines() + good[16:]
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert report["accepted"] == 32
    assert report["rejected"] == BAD
    assert report["records"] == 32
    assert len(state["index"]["records"]) == 32


def test_summary_columns():
    lines = make_lines(15, 64)
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert set(report) == EXPECTED_FIELDS
    assert report["version"] == "1"
    assert report["accepted"] == 64
    assert isinstance(report["top_binaries"], list)
    assert len(report["top_binaries"]) <= 3
    assert json.loads(pipeline.text(state)) == report
