# Validation

This page records what the tool was validated against, where every
validation input came from, and what was **not** validated. The
validation statement in `README.md` is the short version; this is the
evidence.

## Validation inputs and provenance

### 1. Real QNX 8.0 traces — calibration corpus (primary evidence)

Eight real QNX 8.0.0 x86_64 QEMU captures, each a (`.kev`, `traceprinter`
text) pair, ~106,000 events total. The binary parser was
reverse-engineered against this corpus and is validated by diffing it
against the text parser on every event (see `tests/test_fixtures.py`).

| Fixture | Events | Duration | Source |
|---|---|---|---|
| kevlint `test_wide` | 9,262 | 3.00 s | github.com/Adedayoke/kevlint (MIT) |
| kevlint `demo_inversion` | 12,937 | 3.01 s | kevlint (MIT) |
| kevlint `demo_fixed` | 13,226 | 3.01 s | kevlint (MIT) |
| kevlint `system_idle` | 13,938 | 3.00 s | kevlint (MIT) |
| kevscope `inversion` | 16,456 | 1.00 s | github.com/Aschenbath/kevscope (MIT) |
| kevscope `inherit` | 15,846 | 1.00 s | kevscope (MIT) |
| kevscope `mutex-inversion` | 12,122 | 1.00 s | kevscope (MIT) |
| kevscope `ipc-inversion` | 12,511 | 1.00 s | kevscope (MIT) |

Licences: both repositories are MIT-licensed; only their fixture data
files were used, never their code. Attribution is kept here and in
`samples/README.md`. **Note:** kevlint and kevscope are competing
entries in the same hackathon; this project's implementation is
independent — the fixtures serve only as test data.

The corpus is research material and is **not** shipped in this repo
(it lives in `research/samples/` in the author's workspace). The
fixture tests skip gracefully when it is absent
(`QNX_TRACE_FIXTURES` env var overrides the location).

**Result (23 Nov 2026):** binary vs text parser agree on all 106,298
events — identical counts, timestamps, CPUs, classes and names, and
identical parameters/arguments — with exactly two documented
exceptions:

1. **218 KER_EXIT name truncations** — `traceprinter` truncates some
   exit names (`SYNC_CONDVAR_SIG/83`); the binary parser reports the
   full name from the call number (`SYNC_CONDVAR_SIGNAL/83`). The
   `/NN` number matches in every case; the binary form is more correct.
2. **SLOG2 and kernel-call arguments** — the binary parser exposes
   SLOG2's printf format string (text has the formatted message) and
   kernel-call arguments as positional words (`arg0`, `arg1`, …; text
   has `traceprinter`'s named arguments). Neither affects the
   scheduling analyses.

Both parsers report **0 warnings** on all eight fixtures.

### 2. Documented examples

`traceprinter` output excerpts from the public QNX documentation and
the dev.to tutorial *"Run QNX 8.0 on Windows with WSL2 and capture
your first kernel trace"* were used while developing the text parser
(format variants: wide mode, `key = value` form, multi-line payloads,
`USREVENT` shape). These excerpts are © QNX Software Systems /
BlackBerry and are used as internal validation reference only; they
are not redistributed.

### 3. Synthetic traces

- `samples/synthetic_priority_inversion.txt` — hand-written, with a
  known answer (800 µs inversion, 1 deadline miss in 2 jobs); verified
  by running the CLI (see `samples/README.md`).
- Unit tests build synthetic `.kev` files in-memory
  (`tests/test_kev_parser.py`) and synthetic event streams
  (`tests/test_analysis.py`): 29 unit tests, all passing.

## Analysis validation against the corpus

The analysis engine was checked against the known stories of the
fixtures:

- `test_wide` (idle system): **0 inversions** — correct.
- `demo_inversion` vs `demo_fixed`: the inversion demo shows 32
  inversions (2 notable, worst 88.4 µs, victim `fusion_rt` prio 50
  blocked by `fusion_holder` prio 10); the fixed version shows a
  similar count of small inversions but the per-thread story differs
  clearly — `fusion_server` THRECEIVE time 418 ms (inversion) vs
  141 ms (fixed), `sensor_b` worst latency 25.5 ms vs 1.19 ms.
- `system_idle`: 2 tiny inversions (~37 µs, below the 50 µs notable
  threshold) — consistent with an idle system.

Known analysis limitation: the classic mutex/IPC inversion *chain*
(a victim blocked on a lock while the holder is starved) is not
detected as a single finding — the detector measures per-wait CPU
inversion only. The per-thread blocked-time tables in the report tell
that part of the story instead.

## What was NOT validated (honesty statement)

- **No live QNX 8.0 QEMU validation was performed.** The tool was
  built without a local SDP (the Software Center download requires a
  myQNX password, which was unavailable), so no trace was ever
  captured by the author on a live QNX system, and no end-to-end
  `tracelogger` → `.kev` → this tool run was done on a live target.
  All real-trace validation comes from the third-party calibration
  corpus above.
- Guest timings from emulated sources are **not** credible real-time
  proof; the corpus traces are QEMU captures and their absolute
  timings reflect the emulator, not hardware.
- Format mappings labelled **inferred** in `docs/kev-format.md`
  (e.g. `PROCCREATE`/`PROCDESTROY` event numbers, `CONTROL :DROPPED`,
  class 6) follow documented patterns but were not observed in the
  corpus.
- SLOG2 printf reconstruction and named kernel-call argument decoding
  from `.kev` are not implemented (see `docs/kev-format.md`).

## Test suite

```console
$ python -m pytest tests/ -q
45 passed in 5.62s
```

29 unit tests (text parser, binary parser incl. malformed-input
handling, analysis) + 16 fixture tests (8 fixtures × parser diff and
name extraction).
