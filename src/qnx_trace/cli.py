"""Command-line interface for the QNX Trace Analyzer (``qnx-trace``).

Usage::

    qnx-trace analyze <trace.kev|trace.txt> [--format auto|kev|text]
        [--deadlines config.json] [--html out.html] [--json out.json]
        [--min-inversion-us N] [--notable-inversion-us N] [--quiet]
    qnx-trace validate <trace.kev|trace.txt> [--format auto|kev|text]
    qnx-trace --version
"""

from __future__ import annotations

import argparse
import gzip
import json
import sys
from pathlib import Path

from . import __version__
from .analysis import Analysis, _fmt_us, _us, load_deadlines
from .kev_parser import parse_kev_file
from .report import write_html
from .text_parser import parse_text, parse_text_file


def _detect_format(path, fmt):
    if fmt != "auto":
        return fmt
    name = str(path).lower()
    if name.endswith(".kev"):
        return "kev"
    if name.endswith(".txt.gz"):
        return "text"
    # Sniff the first bytes: .kev starts with the keyword header.
    with open(path, "rb") as fh:
        head = fh.read(32)
    if head.startswith(b"TRACE_HEADER_BEGIN::"):
        return "kev"
    return "text"


def parse_trace(path, fmt="auto"):
    """Parse a trace file (either format). Returns a parse result."""
    fmt = _detect_format(path, fmt)
    if fmt == "kev":
        return parse_kev_file(str(path))
    if str(path).endswith(".gz"):
        with gzip.open(path, "rt", errors="replace") as fh:
            return parse_text(fh.read().splitlines(), source=str(path))
    return parse_text_file(str(path))


def _print_warnings(result, quiet):
    if not quiet:
        for lineno, line in result.warnings[:20]:
            print(f"warning: line/record {lineno}: {line}", file=sys.stderr)
        if len(result.warnings) > 20:
            print(f"warning: ... and {len(result.warnings) - 20} more",
                  file=sys.stderr)


def _print_summary(analysis):
    tr = analysis.trace
    print(f"Trace: {tr.source}")
    print(f"Events: {len(tr.events):,}  Duration: "
          f"{_fmt_us(_us(tr, tr.duration_cycles))}  "
          f"CPUs: {tr.header.cpu_count or '?'}  "
          f"Cycles/sec: {tr.cycles_per_sec or 'unknown'}")
    print(f"Threads: {len(analysis.threads)}  "
          f"Inversions: {len(analysis.inversions)}")
    print()
    for finding in analysis.findings:
        sev = finding.get("severity", "info").upper()
        print(f"[{sev}] {finding.get('text', '')}")
    if analysis.deadline_results:
        print()
        for key, res in analysis.deadline_results.items():
            print(f"Deadline {tr.thread_label(*key)}: "
                  f"{res['misses']} miss(es) in {res['jobs']} jobs, "
                  f"worst response {_fmt_us(res['worst_response_us'])}")


def cmd_analyze(args):
    path = Path(args.trace)
    if not path.exists():
        print(f"error: no such file: {path}", file=sys.stderr)
        return 2
    try:
        result = parse_trace(path, args.format)
    except (ValueError, OSError) as exc:
        print(f"error: cannot parse {path}: {exc}", file=sys.stderr)
        return 2
    _print_warnings(result, args.quiet)
    deadlines = {}
    if args.deadlines:
        try:
            deadlines = load_deadlines(args.deadlines)
        except (OSError, ValueError) as exc:
            print(f"error: cannot load deadlines file: {exc}",
                  file=sys.stderr)
            return 2
    analysis = Analysis(result.trace, deadlines=deadlines,
                        min_inversion_us=args.min_inversion_us,
                        notable_inversion_us=args.notable_inversion_us)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(analysis.to_dict(), fh, indent=2, default=str)
        if not args.quiet:
            print(f"JSON summary written to {args.json}")
    if args.html:
        write_html(analysis, args.html)
        if not args.quiet:
            print(f"HTML report written to {args.html}")
    if not args.quiet:
        _print_summary(analysis)
    return 0


def cmd_validate(args):
    path = Path(args.trace)
    if not path.exists():
        print(f"error: no such file: {path}", file=sys.stderr)
        return 2
    try:
        result = parse_trace(path, args.format)
    except (ValueError, OSError) as exc:
        print(f"error: cannot parse {path}: {exc}", file=sys.stderr)
        return 2
    tr = result.trace
    print(f"OK: {len(tr.events):,} events, {len(result.warnings)} warning(s), "
          f"duration {_fmt_us(_us(tr, tr.duration_cycles))}")
    _print_warnings(result, quiet=False)
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog="qnx-trace",
        description="Analyse QNX kernel traces (.kev or traceprinter text): "
                    "scheduling latency, priority inversions, ISR/DPC time, "
                    "deadline misses.")
    parser.add_argument("--version", action="version",
                        version=f"qnx-trace {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_an = sub.add_parser("analyze", help="analyse a trace and report")
    p_an.add_argument("trace", help="trace file (.kev or traceprinter .txt)")
    p_an.add_argument("--format", choices=["auto", "kev", "text"],
                      default="auto",
                      help="input format (default: auto-detect)")
    p_an.add_argument("--deadlines", metavar="FILE",
                      help="deadline config JSON (see docs/deadlines.md)")
    p_an.add_argument("--html", metavar="FILE",
                      help="write a self-contained HTML timeline report")
    p_an.add_argument("--json", metavar="FILE",
                      help="write the analysis summary as JSON")
    p_an.add_argument("--min-inversion-us", type=float, default=None,
                      help="smallest inversion window to report "
                           "(default: 1 us)")
    p_an.add_argument("--notable-inversion-us", type=float, default=None,
                      help="inversion time that counts as notable "
                           "(default: 50 us)")
    p_an.add_argument("--quiet", action="store_true",
                      help="suppress the text summary")
    p_an.set_defaults(func=cmd_analyze)

    p_val = sub.add_parser("validate", help="parse a trace and report "
                                           "counts/warnings only")
    p_val.add_argument("trace", help="trace file (.kev or traceprinter .txt)")
    p_val.add_argument("--format", choices=["auto", "kev", "text"],
                       default="auto")
    p_val.set_defaults(func=cmd_validate)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
