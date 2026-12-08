# Codelab: Analyse a QNX Kernel Trace with QNX Trace Analyzer

**Time:** ~30 minutes · **Level:** intermediate (you know what a QNX
thread and a priority are; no QNX target needed) · **You will learn:**
how to parse a QNX `.kev` trace, find scheduling latency and priority
inversions, check deadlines, and read the HTML timeline report.

> **Honesty note — read first.** This tool was built and validated
> **without a live QNX 8.0 system**: the `.kev` parser was
> reverse-engineered and validated against a corpus of 8 real QNX 8.0
> traces (~106,000 events) and synthetic traces with known answers
> (see `docs/VALIDATION.md`). No trace was ever captured by the author
> on a live QNX target, and the absolute timings in the sample traces
> come from QEMU captures — they are not hardware real-time evidence.
> Everything in this codelab runs on the traces shipped in `samples/`;
> no QNX target, no SDP and no licence are needed.

## What you need

- Python 3.10 or newer (check with `python3 --version`).
- A terminal. No other dependencies — the tool has none.
- About 5 minutes for setup, then three hands-on steps.

## Step 0 — Install

```console
$ git clone <this repo>
$ cd QNX-Trace-Analyzer
$ python3 -m venv .venv && .venv/bin/pip install -e .
$ qnx-trace --version
qnx-trace 0.1.0
```

Verify the install by running the test suite (45 tests, a few
seconds). You should see `45 passed`:

```console
$ .venv/bin/python -m pytest tests/ -q
45 passed in 5.58s
```

## Step 1 — Validate a real `.kev` file (parse only)

`samples/demo_inversion_excerpt.kev` is the first trace buffer
(1,009 records, 423 events, ~200 ms) of a **real QNX 8.0.0 x86_64
QEMU capture** of a priority-inversion demo (kevlint, MIT — see
`samples/README.md` for provenance). `validate` parses it and reports
counts and warnings, without analysing:

```console
$ qnx-trace validate samples/demo_inversion_excerpt.kev
OK: 423 events, 0 warning(s), duration 200.82 ms
```

What this tells you:

- **423 events** — the parser read every 16-byte `traceevent_t`
  record in the buffer.
- **0 warnings** — no malformed records, no truncated strings, no
  out-of-range lengths. (`.kev` input is treated as untrusted: all
  lengths, counts and string payloads are bounds-checked; malformed
  input produces warnings, never unchecked reads.)
- **200.82 ms** — the trace covers about a fifth of a second.

The same file also ships as `traceprinter` text
(`samples/demo_inversion_excerpt.txt`). The two parse to the same
event stream — try `qnx-trace validate` on the `.txt` file and compare
the counts.

> **Why two formats?** QNX developers get traces two ways:
> `tracelogger` writes binary `.kev` files, and `traceprinter`
> converts them to human-readable text. This tool accepts both, so
> you can work with whichever you have.

## Step 2 — Analyse a trace with a known answer

`samples/synthetic_priority_inversion.txt` is a small hand-written
`traceprinter` trace with a scheduling story that is known in
advance (1 MHz cycle rate, so 1 cycle = 1 µs):

- `rt_task` (priority 50), job 1: becomes ready at 2000 µs, runs at
  2800 µs — an **800 µs priority inversion**, because low-priority
  `holder` (priority 10) ran on CPU 0 the whole time. Response
  1200 µs.
- `rt_task`, job 2: ready at 5000 µs, runs at 5100 µs — no
  inversion, response 400 µs.
- A 50 µs interrupt (`THINTR`) on CPU 1.

Analyse it with the example deadline config
(`samples/deadlines.example.json` gives `rt_task` a 500 µs deadline)
and write both the HTML report and the JSON summary:

```console
$ qnx-trace analyze samples/synthetic_priority_inversion.txt \
    --deadlines samples/deadlines.example.json \
    --html report.html --json summary.json
JSON summary written to summary.json
HTML report written to report.html
Trace: samples/synthetic_priority_inversion.txt
Events: 24  Duration: 7.00 ms  CPUs: 2  Cycles/sec: 1000000
Threads: 6  Inversions: 1

[INFO] Worst scheduling latency: thread rt_task (100:2) waited 800.0 us between becoming ready and running.
[WARNING] Priority inversion: thread rt_task (100:2) (priority 50) waited 800.0 us to be scheduled on CPU 0, of which 800.0 us was spent while lower-priority thread holder (100:1) (priority 10) ran on that CPU.
[CRITICAL] Deadline miss: thread rt_task (100:2) missed its 500 us deadline 1 time(s) in 2 jobs (worst response 1.20 ms).

Deadline rt_task (100:2): 1 miss(es) in 2 jobs, worst response 1.20 ms
```

Every number in that output is the known answer from the trace
itself — the tool recovered exactly the story that was written into
it: the 800 µs inversion, the 1 miss in 2 jobs, the 1.20 ms worst
response. If you change the deadline in `deadlines.example.json`
from 500 to 1500 µs and re-run, the `[CRITICAL]` line disappears:
job 1's 1200 µs response now meets the deadline.

### Reading the three findings

| Severity | Finding | What it means |
|---|---|---|
| `[INFO]` | Worst scheduling latency 800.0 µs | The longest time any thread spent between becoming ready (`THREADY`) and actually running. Measured with the priority at the ready event — QNX priority inheritance changes a thread's priority over time, so the last-seen priority would be wrong. |
| `[WARNING]` | Priority inversion 800.0 µs | While `rt_task` waited, its **own CPU** (CPU 0) ran a lower-priority thread (`holder`, prio 10) for the whole 800 µs. The detector is CPU-aware: low-priority work on *another* CPU does not delay the waiter, and idle time is not inversion. |
| `[CRITICAL]` | Deadline miss 1 in 2 jobs | A *job* is one activation → next block. `rt_task` had 2 jobs; job 1 took 1200 µs against a 500 µs deadline. |

## Step 3 — Read the HTML report

Open `report.html` in a browser. It is a single self-contained file
(inline CSS/SVG, no CDN, no JavaScript dependencies), so it works
offline and can be attached to a bug report. It has seven sections:

1. **Findings** — the same `[INFO]` / `[WARNING]` / `[CRITICAL]`
   lines as the console, with severity colouring.
2. **Timeline** — a per-CPU timeline of thread runs, with inversion
   windows highlighted. In the synthetic trace you can see the
   2000–2800 µs window on CPU 0 where `holder` runs while `rt_task`
   waits.
3. **CPU utilisation** — per-CPU observed / idle / interrupt time.
   For the synthetic trace: CPU 0 16.67% utilised, CPU 1 35.48%
   (its 50 µs of interrupt time is counted separately).
4. **Worst scheduling latency** — per-thread ready→running waits
   (worst and mean).
5. **Priority inversions** — every inversion window, with the
   blocking threads and their overlap.
6. **Deadlines** — per-thread jobs, misses, worst response.
7. **Threads** — run time, ready waits, activations, jobs and
   blocked time per thread, plus the raw JSON summary.

## Step 4 — Analyse the real `.kev` excerpt

Now run the same analysis on the real capture from Step 1:

```console
$ qnx-trace analyze samples/demo_inversion_excerpt.kev --html kev-report.html --json kev-summary.json
JSON summary written to kev-summary.json
HTML report written to kev-report.html
Trace: samples/demo_inversion_excerpt.kev
Events: 423  Duration: 200.82 ms  CPUs: 2  Cycles/sec: 2804090125
Threads: 11  Inversions: 0

[INFO] Worst scheduling latency: thread 2392089:2 waited 19.39 ms between becoming ready and running.
```

Compare with the synthetic trace:

- **0 inversions** — this is only the first buffer of the demo
  capture, and it contains no inversion window. The excerpt also
  carries no process or thread names (those arrive in later
  buffers), so threads appear as `pid:tid` numbers.
- **19.39 ms worst latency** — a long ready wait in a real capture.
  Note the absolute value comes from a QEMU capture: treat it as
  "this is what the tool found in this trace", not as hardware
  real-time evidence.
- **18 interrupts** of id `0x80010000`, ~341 µs total interrupt
  time, CPU 1 utilisation 91.92% — the interrupt picture is visible
  in the report's CPU utilisation and interrupt tables even when
  there is no inversion to find.

The JSON summary (`kev-summary.json`) has the same shape as the
synthetic one: `source`, `events`, `duration_us`, `threads`,
`cpu`, `inversions`, `interrupts`, `intr_time_total_us`,
`deadlines`, `periodicity`, `findings`. You can diff the two files
to see how a real capture differs from a hand-written one.

## Step 5 — Use your own trace

On a QNX target, capture with `tracelogger` and convert with
`traceprinter` (or keep the `.kev` — the tool reads it directly):

```console
# on the QNX target
$ tracelogger -f /tmp/mytrace.kev
# ... run your workload ...
# back on the host
$ qnx-trace analyze /tmp/mytrace.kev --html report.html --json summary.json
$ qnx-trace analyze mytrace.txt --html report.html   # text form also works
```

Add deadlines for the threads you care about. The config is a JSON
object mapping threads to deadlines, by name or by `pid/tid` (see
`docs/deadlines.md` and `samples/deadlines.example.json`):

```json
{"threads": [{"deadline_us": 500, "thread_name": "rt_task"}]}
```

Then re-run and read the Deadlines section of the report.

### Tuning what counts as an inversion

- `--min-inversion-us N` (default 1 µs) — the smallest inversion
  window to report at all.
- `--notable-inversion-us N` (default 50 µs) — the inversion time
  that counts as *notable*. On a busy or idle system you will see
  many tiny inversions; raising this threshold keeps the report
  focused on the ones that matter. (In the full calibration corpus,
  the idle-system fixture showed 2 inversions of ~37 µs — below the
  50 µs notable threshold, consistent with an idle system.)

## Understanding the analyses

- **Scheduling latency** — per-thread ready→running waits, worst
  and mean, measured with the event-time priority.
- **Priority inversion** — CPU-aware per-wait inversion, as in Step
  2. Known limitation: the classic mutex/IPC inversion *chain* (a
  victim blocked on a lock while the holder is starved) is not
  detected as a single finding — the detector measures per-wait CPU
  inversion only. The per-thread blocked-time tables in the report
  tell that part of the story instead.
- **ISR/DPC time** — `THINTR` time per CPU, interrupt delivery
  counts per interrupt id, and run time of interrupt-service
  threads (`IST_ATTACH`).
- **Deadline misses** — per-thread jobs checked against your
  deadline config.
- **Periodicity** — automatic period/jitter estimation for threads
  with regular activations.
- **CPU utilisation** — per-CPU observed/idle/interrupt time.

## Going further

- `docs/kev-format.md` — the `.kev` binary layout as
  reverse-engineered from the calibration corpus, with every mapping
  labelled **verified** or **inferred**.
- `docs/VALIDATION.md` — the full validation evidence: the 8-trace
  calibration corpus, the binary-vs-text parser agreement on all
  106,298 events, and the honesty statement about what was *not*
  validated.
- `docs/deadlines.md` — the deadline config format in detail.
- `tests/` — 45 tests: text parser, binary parser (including
  malformed-input handling), analysis, and fixture tests that diff
  the binary parser against the text parser on the calibration
  corpus (they skip gracefully when the corpus is absent).
