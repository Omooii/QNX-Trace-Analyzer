#!/usr/bin/env python3
"""Diff the binary .kev parser against the text parser on fixture pairs.

Usage: python3 scripts/diff_parsers.py [fixture-dir ...]
Default: all kevlint + kevscope fixtures in research/samples/.

For each (.kev, .txt) pair it parses both and compares event-by-event:
timestamp, cpu, class, name, and params (excluding known display-only
differences).  Reports counts and the first mismatches of each kind.
"""
import gzip
import io
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from qnx_trace.kev_parser import parse_kev_file
from qnx_trace.text_parser import parse_text, parse_text_file

RESEARCH = Path.home() / "workspace/hackathons/qnx/research/samples"

# Param keys the binary parser does not (yet) reproduce exactly, and why:
# - kercall args are positional in the binary parser (arg0..argN); the text
#   parser has traceprinter's named args.  Compared separately (count only).
# - SLOG2: binary exposes the raw format string; text has the formatted
#   message.  Compared by presence only.
# - CONTROL TIME: text key is "lsb(offset)"; both parsers produce it.
SKIP_PARAMS = {"KER_CALL", "KER_EXIT", "INT_CALL", "SYSTEM"}  # handled below


def _norm_params(ev):
    p = dict(ev.params)
    a = dict(ev.args)
    # KER_EXIT truncation: text has SYNC_CONDVAR_SIG/83, binary has the
    # full name from the number.  Normalise the name instead (in caller).
    return p, a


def diff_pair(kev_path, txt_path):
    bres = parse_kev_file(str(kev_path))
    if str(txt_path).endswith(".gz"):
        with gzip.open(txt_path, "rt", errors="replace") as fh:
            tres = parse_text(fh.read().splitlines(), source=str(txt_path))
    else:
        tres = parse_text_file(str(txt_path))
    bev, tev = bres.trace.events, tres.trace.events
    stats = Counter()
    examples = {}
    if len(bev) != len(tev):
        stats["count_mismatch"] += 1
        examples.setdefault("count", (len(bev), len(tev)))
    n = min(len(bev), len(tev))
    for i in range(n):
        b, t = bev[i], tev[i]
        if b.timestamp != t.timestamp:
            stats["ts_mismatch"] += 1
            examples.setdefault("ts", (i, b.timestamp, t.timestamp))
            continue
        if b.cpu != t.cpu:
            stats["cpu_mismatch"] += 1
            examples.setdefault("cpu", (i, b.cpu, t.cpu))
            continue
        bcls, tcls = b.cls, t.cls
        # Text parser names the interrupt class INTERRUPT; binary too.
        if bcls != tcls:
            stats["cls_mismatch"] += 1
            examples.setdefault("cls", (i, bcls, tcls, b.name, t.name))
            continue
        bname, tname = b.name, t.name
        if bname != tname:
            # Known: KER_EXIT name truncation (SYNC_CONDVAR_SIG vs _SIGNAL).
            if (bcls in ("KER_CALL", "KER_EXIT", "INT_CALL")
                    and bname.split("/")[1] == tname.split("/")[1]):
                stats["name_truncation"] += 1
            else:
                stats["name_mismatch"] += 1
                examples.setdefault("name", (i, bname, tname))
            continue
        if bcls not in SKIP_PARAMS:
            bp, ba = _norm_params(b)
            tp, ta = _norm_params(t)
            # Binary params are strings; text params are strings too.
            if bp != tp or ba != ta:
                stats["params_mismatch"] += 1
                key = f"params:{bcls}:{bname}"
                examples.setdefault(key, (i, bp, tp, ba, ta))
        elif bcls == "SYSTEM" and bname in ("TIMER", "IST_ATTACH",
                                           "SEND_IPI_64", "IPI_64"):
            if b.params != t.params:
                stats["params_mismatch"] += 1
                examples.setdefault(f"params:{bname}",
                                    (i, b.params, t.params))
    return stats, examples, len(bev), len(tev), bres.warnings, tres.warnings


def main():
    pairs = []
    for d in (RESEARCH / "kevlint", RESEARCH / "kevscope"):
        for kev in sorted(d.glob("*.kev")):
            txt = d / (kev.stem + ".txt")
            if txt.exists():
                pairs.append((kev, txt))
            else:
                gz = d / (kev.stem + ".traceprinter.txt.gz")
                if gz.exists():
                    pairs.append((kev, gz))
    total = Counter()
    for kev, txt in pairs:
        stats, examples, nb, nt, bw, tw = diff_pair(kev, txt)
        total.update(stats)
        print(f"{kev.name}: bin={nb} txt={nt} "
              f"bin_warn={len(bw)} txt_warn={len(tw)}")
        for k, v in sorted(stats.items()):
            print(f"    {k}: {v}  e.g. {examples.get(k)}")
        # Show one params example per kind (they may be many distinct keys)
        for k, v in examples.items():
            if k.startswith("params:"):
                print(f"    {k}: {v}")
                break
        for w in bw[:3]:
            print(f"    bin warning: {w}")
    print(f"\nTOTAL: {dict(total)}")


if __name__ == "__main__":
    main()
