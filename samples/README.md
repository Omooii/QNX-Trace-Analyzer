# Samples

## `demo_inversion_excerpt.kev` / `.txt` — real QNX 8.0 capture (excerpt)

The first trace buffer (1,009 records, 423 events, ~200 ms) of
`demo_inversion.kev` from **kevlint**
(https://github.com/Adedayoke/kevlint, MIT License, Copyright 2026 Oke
Habeeb Adedayo) — a real QNX 8.0.0 x86_64 QEMU capture of a
priority-inversion demo. The `.txt` file is the `traceprinter` output
for exactly the same events (same 423 events; the two files parse to
identical event streams modulo the known `KER_EXIT` name truncation —
see `docs/VALIDATION.md`).

The excerpt is a single CPU's first buffer, so it contains no process
or thread names (those arrive in later buffers) and no inversion
window. Use it to try the parsers:

```console
$ qnx-trace validate samples/demo_inversion_excerpt.kev
OK: 423 events, 0 warning(s), duration 200.82 ms
$ qnx-trace analyze samples/demo_inversion_excerpt.txt --html report.html
```

The full 8-trace calibration corpus (kevlint + kevscope fixtures) is
research material and is not shipped in this repo; see
`docs/VALIDATION.md`.

## `synthetic_priority_inversion.txt` — synthetic, hand-written

A small hand-written `traceprinter`-format trace (1 MHz cycle rate)
with a known scheduling story, for demonstrating the analyses:

- `rt_task` (prio 50) job 1: ready at 2000 µs, runs at 2800 µs —
  **800 µs priority inversion** (low-priority `holder` ran on CPU 0
  the whole time), response 1200 µs.
- `rt_task` job 2: ready at 5000 µs, runs at 5100 µs — no inversion,
  response 400 µs.
- A 50 µs interrupt (`THINTR`) on CPU 1.

```console
$ qnx-trace analyze samples/synthetic_priority_inversion.txt \
    --deadlines samples/deadlines.example.json
[INFO] Worst scheduling latency: thread rt_task (100:2) waited 800.0 us ...
[WARNING] Priority inversion: thread rt_task (100:2) (priority 50) waited
  800.0 us ... while lower-priority thread holder (100:1) (priority 10) ran ...
[CRITICAL] Deadline miss: thread rt_task (100:2) missed its 500 us deadline
  1 time(s) in 2 jobs (worst response 1.20 ms).
```

## `deadlines.example.json`

Deadline config for the synthetic trace: `rt_task` must respond
within 500 µs. See `docs/deadlines.md` for the config format.
