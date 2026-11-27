# Devpost Submission — QNX Trace Analyzer

> **Submission text for the QNX Global Hackathon (Devpost), category
> Developer Tooling.** Built by Tatang Agus Rudiansyah.
> Demo video: `demo/qnx-trace-analyzer-demo.mp4` (≤ 3 min).
> Repository: public GitHub repo (link added at submission time).

## Inspiration

QNX runs the systems where a missed deadline is not an annoyance but
a failure — cars, medical devices, industrial controllers. When a
real-time thread misses its deadline, the first question is always
"what was the CPU doing instead?" QNX ships `tracelogger` and
`traceprinter` to capture kernel traces, but reading thousands of
raw kernel events by hand to answer that question is slow, and the
binary `.kev` format is only partly documented. I wanted a host tool
that takes a trace file and answers, in one HTML report: which thread
waited, how long, what ran instead, and whether any deadline was
missed.

## What it does

QNX Trace Analyzer is a dependency-free Python host tool
(Python 3.10+, no packages to install) that analyses QNX kernel
traces and reports real-time behaviour:

- **Worst-case scheduling latency** — per-thread ready→running
  waits (worst and mean), measured with the priority at the ready
  event, because QNX priority inheritance changes a thread's
  priority over time.
- **Priority inversions** — CPU-aware: an inversion is measured
  only while the waiter's *own* CPU ran a lower-priority thread.
  Low-priority work on another CPU does not delay the waiter, and
  idle time is not inversion. Kernel pseudo-threads (idle/IPI/clock)
  are excluded.
- **ISR/DPC time** — `THINTR` time per CPU, interrupt delivery
  counts per interrupt id, and run time of interrupt-service
  threads.
- **Deadline misses** — per-thread jobs (activation → next block)
  checked against a JSON deadline config.
- **Periodicity** — automatic period/jitter estimation for threads
  with regular activations, and per-CPU utilisation.

It reads both inputs QNX developers actually have — binary `.kev`
files from `tracelogger` and `traceprinter` text output (including
`.txt.gz`) — and writes a single self-contained HTML timeline report
(inline CSS/SVG, no CDN, no JavaScript dependencies) plus a JSON
summary. Example, on the shipped synthetic trace with a known
answer: it recovers exactly the planted story — an 800 µs priority
inversion, 1 deadline miss in 2 jobs, worst response 1.20 ms.

## How I built it

- **The `.kev` parser is reverse-engineered, not copied.** QNX
  documents the 16-byte `traceevent_t` record and the combine /
  timestamp rules, but not the header bit layout or the numeric
  class/event codes. I derived those from a calibration corpus of
  8 real QNX 8.0 traces (~106,000 events) paired with their
  `traceprinter` output, and validated the parser by diffing it
  against the text parser on every single event
  (`docs/VALIDATION.md`).
- **Defensive parsing throughout.** `.kev` input is untrusted
  (cf. CVE-2026-40272, an out-of-bounds write in QNX's own
  `libtraceparser` on crafted `.kev` files). All lengths, counts and
  string payloads are bounds-checked; malformed input produces
  warnings, never unchecked reads.
- **Analysis first, report second.** The analysis engine works on a
  normalised event stream, so the binary and text parsers share one
  analysis path — which is what makes the binary-vs-text diff a
  meaningful validation.
- **No dependencies, no build step.** One `pip install -e .`,
  one command: `qnx-trace analyze trace.kev --html report.html`.
- **AI assistance disclosure:** code, format research and
  documentation were drafted with an AI coding agent, then validated
  against the real traces described in `docs/VALIDATION.md`. The
  `.kev` format mappings were derived empirically from the
  calibration corpus, not from AI knowledge of the format.

## Challenges I ran into

- **The format is only partly documented.** The header bit layout,
  the event class codes and several event numbers had to be inferred
  from the corpus and labelled as such — every mapping in
  `docs/kev-format.md` is marked **verified** or **inferred**, and
  the inferred ones are listed as not validated.
- **Priority is not a fixed attribute.** QNX priority inheritance
  means a thread's priority changes during a wait, so latency has to
  be measured with the event-time priority. Getting this wrong
  silently mis-attributes inversions.
- **Per-CPU dispatch.** QNX dispatches per-CPU runqueues, so a
  naive "a lower-priority thread ran somewhere while I waited"
  detector reports false inversions. The detector had to become
  CPU-aware, and idle time had to be excluded.
- **No local SDP.** The QNX Software Center download requires a
  myQNX password, which was unavailable — so no live QNX 8.0 QEMU
  validation was possible. The project is honest about that: all
  real-trace validation comes from the third-party calibration
  corpus, and the README says so up front.

## Accomplishments I'm proud of

- **45/45 tests pass**, including 16 fixture tests that diff the
  binary parser against the text parser on the 8-trace corpus.
- **Binary vs text parser agree on all 106,298 events** — identical
  counts, timestamps, CPUs, classes and names, with exactly two
  documented exceptions (a `traceprinter` name truncation where the
  binary form is more correct, and SLOG2 / kernel-call argument
  formatting differences that do not affect the analyses).
- **The demo inversion vs fixed comparison tells the story
  clearly:** `fusion_server` THRECEIVE time 418 ms (inversion) vs
  141 ms (fixed), `sensor_b` worst latency 25.5 ms vs 1.19 ms.
- **A complete codelab** (`docs/CODELAB.md`) walks a new user from
  install to reading their first HTML report in ~30 minutes, using
  only the traces shipped in `samples/`.

## What I learned

- Reverse-engineering a binary format is mostly about finding the
  right *pairs* of evidence: a `.kev` file plus its `traceprinter`
  output for the same capture turns a guessing game into a diff.
- Real-time analysis is full of traps that look like correct
  answers: event-time priority, per-CPU runqueues, kernel
  pseudo-threads. Each one had to be found by testing against
  traces with known stories, not by reasoning alone.
- Honest scope is a feature, not a weakness: saying exactly what
  was and was not validated (no live QNX run) makes the validated
  part trustworthy.

## What's next

- Validate end-to-end on a live QNX 8.0 target (`tracelogger` →
  `.kev` → this tool) once SDP access is available, and re-run the
  corpus validation against traces captured that way.
- Detect the classic mutex/IPC inversion *chain* (victim blocked
  on a lock while the holder is starved) as a single finding —
  today the detector measures per-wait CPU inversion only, and the
  per-thread blocked-time tables tell the rest of the story.
- Named kernel-call argument decoding and SLOG2 printf
  reconstruction from `.kev`.

## Validation scope (honesty statement)

Validated against the documented format, a calibration corpus of
**8 real QNX 8.0 traces (~106,000 events)** and synthetic traces
with known answers — full evidence in `docs/VALIDATION.md`. **Live
QNX 8.0 QEMU validation was NOT performed**: the tool was built
without a local SDP, so no trace was captured by the author on a
live QNX system. Guest timings from emulated sources are not
credible real-time proof; do not cite this tool's numbers as
hardware real-time evidence.
