# QNX Trace Analyzer

A Python host tool that analyses QNX kernel traces and reports
real-time behaviour: **worst-case scheduling latency, priority
inversions, ISR/DPC time, deadline misses and CPU utilisation** — with
a self-contained HTML timeline report.

It parses both inputs QNX developers actually have:

- **binary `.kev` files** from `tracelogger` (the format is only
  partly documented by QNX; this tool implements it as
  reverse-engineered from a calibration corpus of real QNX 8.0 traces
  — see `docs/kev-format.md`), and
- **`traceprinter` text output** (including `.txt.gz`).

Built for the **QNX Global Hackathon** (Devpost, category *Developer
Tooling & Host Tools*). No dependencies — Python 3.10+ only.

Demo video: https://youtu.be/4dRtOa1vhiw
Devpost submission: https://devpost.com/software/qnx-trace-analyzer

## Reviewer checklist

- **QNX version:** QNX 8.0 traces.
- **Target:** host tool supporting QNX 8.0 development; the shipped
  real sample was captured on QNX 8.0.0 x86_64 QEMU.
- **Toolchain:** Python 3.10+ and pip. No QNX SDP, `qcc`, or live
  QNX target is required to run the analyser.
- **QNX inputs:** `tracelogger` binary `.kev` files and
  `traceprinter` text output.
- **Limitation:** no live QNX 8.0 QEMU validation was performed by
  the author (see "Validation scope" below).

## Validation scope (please read)

Validated against the documented format, a calibration corpus of **8
real QNX 8.0 traces (~106,000 events)**, and synthetic traces with
known answers — see `docs/VALIDATION.md` for the full evidence,
provenance and test results.

**Live QNX 8.0 QEMU validation was NOT performed.** This tool was
built without a local SDP (the Software Center download requires a
myQNX password, which was unavailable), so no trace was captured by
the author on a live QNX system. Guest timings from emulated sources
are not credible real-time proof. Do not cite this tool's numbers as
hardware real-time evidence.

## Install

```console
$ git clone https://github.com/Omooii/QNX-Trace-Analyzer.git
$ cd QNX-Trace-Analyzer
$ python3 -m venv .venv && .venv/bin/pip install -e .
$ qnx-trace --version
qnx-trace 0.1.0
```

## Quick start

```console
$ qnx-trace analyze samples/synthetic_priority_inversion.txt \
    --deadlines samples/deadlines.example.json --html report.html
[INFO] Worst scheduling latency: thread rt_task (100:2) waited 800.0 us ...
[WARNING] Priority inversion: thread rt_task (100:2) (priority 50) waited
  800.0 us ... while lower-priority thread holder (100:1) (priority 10) ran ...
[CRITICAL] Deadline miss: thread rt_task (100:2) missed its 500 us deadline
  1 time(s) in 2 jobs (worst response 1.20 ms).
```

```console
$ qnx-trace analyze mytrace.kev --json summary.json --html report.html
$ qnx-trace validate mytrace.kev        # parse only: counts + warnings
```

## Usage

```
qnx-trace analyze <trace.kev|trace.txt> [--format auto|kev|text]
    [--deadlines config.json] [--html out.html] [--json out.json]
    [--min-inversion-us N] [--notable-inversion-us N] [--quiet]
```

- `--format` defaults to auto-detect (`.kev` extension or the
  `TRACE_HEADER_BEGIN` magic; anything else is treated as
  `traceprinter` text).
- `--deadlines` takes a JSON config mapping threads to deadlines
  (by name or pid/tid); see `docs/deadlines.md`.
- `--html` writes a single self-contained HTML file (inline CSS/SVG,
  no CDN, no JavaScript dependencies): findings, per-CPU timeline
  with inversion windows highlighted, latency/inversion/deadline
  tables, and the raw JSON summary.
- `--json` writes the full analysis summary as JSON.

## What it analyses

- **Scheduling latency** — per-thread ready→running waits (worst and
  mean), with event-time priorities: QNX priority inheritance changes
  a thread's priority over time, so waits are measured with the
  priority at the `THREADY` event, never the last-seen priority.
- **Priority inversion** — CPU-aware: an inversion is the measure of
  instants inside a wait during which the waiter's *own* CPU ran a
  lower-priority thread (QNX dispatches per-CPU runqueues; low-priority
  work on another CPU does not delay the waiter). Idle time is not
  inversion. Kernel pseudo-threads (idle/IPI/clock threads of
  procnto) are excluded — their "ready waits" are not real scheduling
  waits.
- **ISR/DPC time** — `THINTR` time per CPU, interrupt delivery counts
  per interrupt id, and run time of interrupt-service threads
  (`IST_ATTACH`).
- **Deadline misses** — per-thread jobs (activation → next block)
  checked against a deadline config; see `docs/deadlines.md`.
- **Periodicity** — automatic period/jitter estimation for threads
  with regular activations.
- **CPU utilisation** — per-CPU observed/idle/interrupt time.

Known limitation: the classic mutex/IPC inversion *chain* (a victim
blocked on a lock while the holder is starved) is not detected as a
single finding — the detector measures per-wait CPU inversion only.
The per-thread blocked-time tables in the report tell that part of
the story instead.

## The `.kev` format

QNX documents the 16-byte `traceevent_t` record and the combine /
timestamp rules, but not the header bit layout or the numeric
class/event codes. This tool implements the format as
reverse-engineered from real QNX 8.0 `.kev` files paired with their
`traceprinter` output. `docs/kev-format.md` records the full layout
with every mapping labelled **verified** or **inferred**.

Defensive parsing: `.kev` input is untrusted (cf. CVE-2026-40272, an
out-of-bounds write in QNX's own `libtraceparser` on crafted `.kev`
files). All lengths, counts and string payloads are bounds-checked;
malformed input produces warnings, never unchecked reads.

## Tests

```console
$ pip install pytest
$ python -m pytest tests/ -q
45 passed in 5.62s
```

29 unit tests (text parser, binary parser incl. malformed-input
handling, analysis) + 16 fixture tests that diff the binary parser
against the text parser on the 8-trace calibration corpus. The corpus
is research material and is not shipped in this repo; the fixture
tests skip gracefully when it is absent (set `QNX_TRACE_FIXTURES` to
its path).

## Samples

`samples/` ships a real QNX 8.0 excerpt (first buffer of kevlint's
`demo_inversion.kev`, MIT, attributed) in both `.kev` and `.txt`
form, plus a hand-written synthetic trace with a known answer and an
example deadline config. See `samples/README.md` for provenance.

## Codelab and submission

- `docs/CODELAB.md` — a ~30-minute step-by-step guide: install,
  validate a real `.kev` file, analyse the synthetic trace with a
  known answer, and read the HTML report.
- `docs/DEVPOST.md` — the Devpost submission write-up (inspiration,
  what it does, how it was built, challenges, what was learned).
- `demo/qnx-trace-analyzer-demo.mp4` — demo video (1:45, 1280×720).
  Watch it on YouTube: https://youtu.be/4dRtOa1vhiw
  install, validation, analysis of the synthetic trace, the HTML
  report, the real `.kev` excerpt, and the validation scope.

## AI assistance disclosure

This tool was built with AI assistance (code, format research and
documentation drafted with an AI coding agent, then validated against
the real traces described in `docs/VALIDATION.md`). The `.kev` format
mappings were derived empirically from the calibration corpus, not
from AI knowledge of the format.

## Licence

MIT — see `LICENSE`.
