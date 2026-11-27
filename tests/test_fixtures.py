"""Fixture validation: binary parser vs text parser on real traces.

Compares the two parsers event-by-event on every (.kev, .txt) pair in the
calibration corpus (real QNX 8.0 captures; see docs/VALIDATION.md).

The corpus lives outside this repo (research material, kept in
``~/workspace/hackathons/qnx/research/samples/``); set
``QNX_TRACE_FIXTURES`` to its path, or run from a checkout that has the
samples next to the repo.  The tests SKIP when the corpus is absent, so a
fresh clone still passes its unit tests.
"""

import gzip
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from qnx_trace.kev_parser import parse_kev_file
from qnx_trace.text_parser import parse_text, parse_text_file

_CANDIDATES = [
    os.environ.get("QNX_TRACE_FIXTURES"),
    str(Path(__file__).resolve().parents[2] / "research" / "samples"),
    str(Path.home() / "workspace/hackathons/qnx/research/samples"),
]
FIXTURES = next((Path(p) for p in _CANDIDATES if p and Path(p).exists()),
                None)


def _pairs():
    if FIXTURES is None:
        return []
    pairs = []
    for d in (FIXTURES / "kevlint", FIXTURES / "kevscope"):
        if not d.exists():
            continue
        for kev in sorted(d.glob("*.kev")):
            txt = d / (kev.stem + ".txt")
            if txt.exists():
                pairs.append((kev, txt))
            else:
                gz = d / (kev.stem + ".traceprinter.txt.gz")
                if gz.exists():
                    pairs.append((kev, gz))
    return pairs


PAIRS = _pairs()


def _load_txt(path):
    if str(path).endswith(".gz"):
        with gzip.open(path, "rt", errors="replace") as fh:
            return parse_text(fh.read().splitlines(), source=str(path))
    return parse_text_file(str(path))


@pytest.mark.parametrize("kev,txt", PAIRS,
                         ids=[k.stem for k, _ in PAIRS])
def test_binary_matches_text(kev, txt):
    """Binary and text parsers agree on every event (modulo known diffs)."""
    if FIXTURES is None:
        pytest.skip("calibration corpus not available")
    bres = parse_kev_file(str(kev))
    tres = _load_txt(txt)
    assert not bres.warnings, bres.warnings[:3]
    assert not tres.warnings, tres.warnings[:3]
    bev, tev = bres.trace.events, tres.trace.events
    assert len(bev) == len(tev)
    for i, (b, t) in enumerate(zip(bev, tev)):
        assert b.timestamp == t.timestamp, f"event {i}: timestamp"
        assert b.cpu == t.cpu, f"event {i}: cpu"
        assert b.cls == t.cls, f"event {i}: class {b.cls} != {t.cls}"
        if b.name != t.name:
            # Only known difference: KER_EXIT name truncation in text
            # (SYNC_CONDVAR_SIG vs SYNC_CONDVAR_SIGNAL); the number must
            # still match.
            assert "/" in b.name and "/" in t.name, \
                f"event {i}: name {b.name} != {t.name}"
            assert b.name.split("/")[1] == t.name.split("/")[1], \
                f"event {i}: name {b.name} != {t.name}"
        if b.cls in ("KER_CALL", "KER_EXIT", "INT_CALL"):
            continue  # binary args are positional, text args are named
        if b.name == "SLOG2":
            continue  # binary has the format string, text the message
        assert b.params == t.params, \
            f"event {i} {b.cls} {b.name}: params {b.params} != {t.params}"
        assert b.args == t.args, \
            f"event {i} {b.cls} {b.name}: args {b.args} != {t.args}"


@pytest.mark.parametrize("kev,txt", PAIRS,
                         ids=[k.stem for k, _ in PAIRS])
def test_names_extracted_identically(kev, txt):
    if FIXTURES is None:
        pytest.skip("calibration corpus not available")
    bres = parse_kev_file(str(kev))
    tres = _load_txt(txt)
    assert bres.trace.process_names == tres.trace.process_names
    assert bres.trace.thread_names == tres.trace.thread_names
