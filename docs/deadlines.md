# Deadline configuration

`qnx-trace analyze --deadlines config.json` checks whether periodic
threads meet their deadlines. A **job** is one activation-to-blocking
interval of a thread: the thread becomes ready (after being blocked),
runs, and blocks again. The **response time** is activation → blocking.
A job **misses** its deadline when its response time exceeds
`deadline_us`.

## Format

```json
{
  "threads": [
    { "thread_name": "fusion_rt", "deadline_us": 500 },
    { "pid": 2392087, "tid": 2, "deadline_us": 500 },
    { "name": "sensor_task", "deadline_us": 1000 }
  ]
}
```

Each entry in `threads` needs a thread selector and a `deadline_us`
(microseconds, may be fractional):

| Selector | Meaning |
|---|---|
| `thread_name` | exact thread name (from `PROCTHREAD_NAME` events) |
| `name` | exact thread name; falls back to an exact process-name match (first thread of that process) |
| `pid` + `tid` | numeric process/thread ids |

Entries that match no thread in the trace are silently skipped (a
thread that never appears cannot be checked). Entries for threads with
no observed jobs are reported with `jobs: 0` and a `no jobs observed`
note.

## Example

For the `demo_inversion` sample (see `samples/`), the real-time thread
is `fusion_rt` at priority 50:

```json
{
  "threads": [
    { "thread_name": "fusion_rt", "deadline_us": 200 }
  ]
}
```

```console
$ qnx-trace analyze demo_inversion.kev --deadlines deadlines.json
...
[CRITICAL] Deadline miss: thread fusion_rt ... missed its 200 us deadline ...
```

## Notes

- Response time here is **activation → next block**, which includes the
  scheduling wait plus the run. It is the quantity a periodic control
  thread's deadline usually constrains. It is *not* the pure scheduling
  latency (ready → running), which is reported separately.
- Jobs are only counted when the thread both runs and blocks again
  inside the trace; a job still running at the end of the trace is not
  counted.
- If the trace has no `TRACE_CYCLES_PER_SEC` header, response times
  cannot be converted to microseconds and no deadline misses are
  reported (`worst_response_us` stays 0). `.kev` files always carry
  the header; for text input, make sure the header block (the
  `KEY:: value` lines before `-- KERNEL EVENTS --`) is included.
