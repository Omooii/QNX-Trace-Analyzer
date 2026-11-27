# The `.kev` binary format (as implemented by this tool)

QNX documents the `traceevent_t` record shape and the combine/timestamp
rules in the SDP *System Analysis Toolkit* documentation, but the numeric
class/event codes, the header bit layout and the file framing are **not**
published. This page records the format as **reverse-engineered from a
calibration corpus** of real QNX 8.0 `.kev` files paired with their
`traceprinter` text output (see `docs/VALIDATION.md` for the corpus and
its provenance).

Every mapping below is labelled **verified** (confirmed by aligning binary
records with `traceprinter` output on the calibration corpus — 106,298
events across 8 traces, 0 mismatches) or **inferred** (follows a
documented pattern but was not observed in the corpus). Inferred entries
are decoded but flagged as such in the parser source.

## File framing (verified)

```
TRACE_HEADER_BEGIN::TRACE_DATE::<date>TRACE_...::<value>...
TRACE_HEADER_END::
<syspage blob, TRACE_SYSPAGE_LEN bytes>
<16-byte traceevent_t records>
```

The header is a flat run of `TRACE_<KEY>::<value>` pairs with no
separators; a key's value runs until the next `TRACE_` marker. Relevant
keys: `TRACE_SYSPAGE_LEN` (syspage blob length), `TRACE_LITTLE_ENDIAN`
(`TRUE`/`FALSE`), `TRACE_CYCLES_PER_SEC`, `TRACE_CPU_NUM`,
`TRACE_CYCLE_ARM`/`TRACE_CYCLE_X86` (timer source).

The event body is a whole number of 16-byte records. The corpus shows
buffers of ~1,009–1,010 records per CPU, each starting with a `TIME`
event, then a `BUFFER` event, then trace events, then a `BUFFER_END`
event; buffers for all CPUs are concatenated (CPU 0 first in the corpus).

## Record layout (verified)

`traceevent_t`, 16 bytes, target endianness (`TRACE_LITTLE_ENDIAN`):

| Field | Bytes | Meaning |
|---|---|---|
| `header` | 0–3 | bit-packed (below) |
| `data[0]` | 4–7 | low 32 bits of the cycle timestamp |
| `data[1]` | 8–11 | event data word 1 |
| `data[2]` | 12–15 | event data word 2 |

Header bit layout (empirical):

| Bits | Field |
|---|---|
| 31–30 | struct flag: 0 = simple, 1 = combine-begin (CB), 2 = combine-continue (CC), 3 = combine-end (CE) |
| 27–24 | CPU number |
| 23–16 | flags (bit 16 set only for SYSTEM SLOG2 — part of its identity) |
| 15–10 | internal class (6 bits) |
| 9–0 | internal event (10 bits) |

**Timestamps.** The full 64-bit timestamp is `(msb << 32) | data[0]`, where
`msb` is tracked per CPU from `CONTROL :TIME` events (`data[1]` is the new
high word). A `TIME` event's own timestamp uses its new `msb`.

**Combine events.** A logical event spanning several slots shares one
timestamp, CPU, class and event code. Slots arrive in order CB → CC* → CE,
but other events may interleave between a combine's slots. Each slot
contributes `data[1]`/`data[2]` (8 bytes); a combine's payload is the
concatenation of its slots' words. Distinct simple events *can* share a
timestamp, so (cpu, timestamp) alone is not a unique key — combines are
keyed by (cpu, timestamp, class, event) with a FIFO queue per key.

## Classes (verified)

| Internal | Class | Notes |
|---|---|---|
| 1 | CONTROL | TIME / BUFFER / BUFFER_END |
| 2 | KER_CALL / KER_EXIT / INT_CALL | kernel calls (see below) |
| 3 | INTERRUPT | INT_DELIVER |
| 4 | THREAD / PROCESS | `_TRACE_PR_TH_C` — states 0–30 are thread states, 64+ are process events |
| 5 | SYSTEM | TIMER, IST_ATTACH, IPI, MMAP, PATHMGR_OPEN, SLOG2 |
| 6 | (unobserved) | possibly USER / PMU / SEC / EMPTY |
| 7 | COMM | message/pulse events |

## CONTROL (verified)

| Event | Name | Data |
|---|---|---|
| 1 | TIME | `data[1]` = timestamp high word, `data[2]` = low word |
| 2 | BUFFER | `data[1]` = sequence, `data[2]` = number of events in the buffer |
| 3 | DROPPED | (inferred by elimination; not observed) |
| 4 | BUFFER_END | `data[1]` = `data[2]` = `0xe6e6e6e6` fill (`cookie1`/`cookie2`) |

## Kernel calls (verified)

The 10-bit event field encodes the call as:

- bits 6–0: call number (0–127; `_TRACE_MAX_KER_CALL_NUM` = 128)
- bit 7 (0x80): exit — event = number + 128
- bit 8 (0x100): interrupted — event = number + 256
- bit 9 (0x200): 64-bit data — event = number + 512

So `MSG_SENDV/11` appears as event 11 (enter), 139 (exit), 523 (enter, 64-bit),
651 (exit, 64-bit). Call numbers verified against `traceprinter` output:

1 TRACE_EVENT, 4 SYS_SRANDOM, 11 MSG_SENDV, 12 MSG_SENDVNC, 13 MSG_ERROR,
14 MSG_RECEIVEV, 15 MSG_REPLYV, 16 MSG_READV, 20 MSG_SEND_PULSE,
24 MSG_RECEIVEPULSEV, 29 SIGNAL_ACTION, 30 SIGNAL_PROCMASK,
32 SIGNAL_WAITINFO, 39 CONNECT_ATTACH, 40 CONNECT_DETACH,
41 CONNECT_SERVER_INFO, 42 CONNECT_CLIENT_INFO, 46 THREAD_CREATE,
47 THREAD_DESTROY, 48 THREAD_DESTROYALL, 50 THREAD_JOIN, 52 THREAD_CTL,
53 THREAD_CTLEXT, 60 INTERRUPT_UNMASK, 65 CLOCK_TIME, 72 TIMER_SETTIME,
75 TIMER_TIMEOUT, 77 SYNC_RWLOCK, 80 SYNC_MUTEX_LOCK, 81 SYNC_MUTEX_UNLOCK,
82 SYNC_CONDVAR_WAIT, 83 SYNC_CONDVAR_SIGNAL, 84 SYNC_SEM_POST,
85 SYNC_SEM_WAIT, 91 SCHED_INFO, 104 SYNC_TYPE_DESTROY.

Unknown call numbers are reported as `KER_<n>` (never dropped).

**Arguments.** The binary parser exposes kernel-call arguments as raw
positional words (`arg0`, `arg1`, …); named argument decoding (from the
documented per-call layouts) is not implemented yet. Use `traceprinter`
text input when named kernel-call arguments matter. The scheduling
analyses do not use kernel-call arguments.

## INTERRUPT (verified)

| Event | Name | Data |
|---|---|---|
| 7 | INT_DELIVER | `data[1]` = interrupt id |

`INT_ENTR` / `INT_EXIT` / `INT_HANDLER_*` events were not present in the
calibration corpus; unknown interrupt events are reported as `INT_<n>`.

## THREAD (verified)

Thread-state events (class 4, events 0–30). Simple events carry
`pid, tid`; wide-mode (`tracelogger -w`) combines add `priority, policy`
in the CE slot.

| Event | Name | Event | Name |
|---|---|---|---|
| 0 | THDEAD | 16 | THINTR |
| 1 | THRUNNING | 17 | THSEM |
| 2 | THREADY | 18 | THWAITCTX |
| 3 | THSTOPPED | 24 | THCREATE |
| 4 | THSEND | 25 | THDESTROY |
| 5 | THRECEIVE | 26 | THMUON_MUTEX |
| 6 | THREPLY | 27 | THTRACEBUFFER |
| 7 | THSTACK | 30 | THSEND_NOTIFY |
| 8 | THWAITTHREAD | | |
| 9 | THWAITPAGE | | |
| 10 | THSIGSUSPEND | | |
| 11 | THSIGWAITINFO | | |
| 12 | THNANOSLEEP | | |
| 13 | THMUTEX | | |
| 14 | THCONDVAR | | |
| 15 | THJOIN | | |

Events 19–23, 28, 29, 31+ are not assigned in the corpus and are reported
as `THREAD_<n>`.

## PROCESS (verified: 192, 320; rest inferred)

Process events follow `(bit+1) << 6` from the external bitmask, i.e.
64 PROCCREATE, 128 PROCDESTROY, 192 PROCCREATE_NAME, 256 PROCDESTROY_NAME,
320 PROCTHREAD_NAME. `PROCCREATE_NAME` is a combine: CB carries
`ppid, pid`, continuation slots carry the process name as NUL-terminated
bytes (8 per slot). `PROCTHREAD_NAME`: CB carries `pid, tid`, continuations
carry the thread name.

## SYSTEM (verified)

| Event | Name | Slots | Data |
|---|---|---|---|
| 2 | PATHMGR_OPEN | 3–4 | `pid, tid`, pathname bytes |
| 6 | MMAP | 6 | `pid, vaddr(64), len(64), flags, prot, fd, align(64), offset(64)` |
| 7 | MUNMAP | 3 | `pid, vaddr(64), len(64)` |
| 12 + bit 16 | SLOG2 | ~10–18 | binary slog2 header + printf format string and args |
| 18 | TIMER | 2 | `pid, tid, timer_id (signed), flags` |
| 29 | IST_ATTACH | 3 | `pid, tid, intr_id, intr_cpu (0xFFFFFFFF = none), flags, ist_prio` |
| 528 | IPI_64 | 3 | `ipicmd, 0, 0, 0, 0, 0` |
| 544 | SEND_IPI_64 | 1 | `target_cpu, ipicmd` |

**SLOG2** is decoded best-effort only: the parser exposes the raw header
words and the longest printable ASCII run (the printf format string).
Full printf reconstruction (substituting the arguments) is not
implemented — `traceprinter` text input keeps the formatted message.

## COMM (verified)

| Event | Name | Data |
|---|---|---|
| 0 | SND_MESSAGE | `rcvid, pid` |
| 1 | SND_PULSE | `scoid, pid` |
| 2 | REC_MESSAGE | `rcvid, pid` |
| 3 | REC_PULSE | `scoid, pid` |
| 4 | SND_PULSE_EXE | `scoid, pid` |
| 5 | SND_PULSE_DIS | `scoid, pid` |
| 10 | REPLY_MESSAGE | `tid, pid` |
| 11 | MSG_ERROR | `tid, pid` |

`rcvid`/`scoid` are printed as `0x%08x` to match `traceprinter`.

## Defensive parsing

`.kev` input is untrusted: CVE-2026-40272 was an out-of-bounds write in
QNX's own `libtraceparser` triggered by a crafted `.kev` file. This parser
bounds-checks every length and count against the actual file size
(header scan, syspage length, record count, open combines, combine size,
string payloads) and turns malformed input into warnings, never unchecked
reads. See `tests/test_kev_parser.py` for the malformed-input tests.
