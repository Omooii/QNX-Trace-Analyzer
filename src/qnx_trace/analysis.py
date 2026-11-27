"""Real-time analyses over a parsed QNX kernel trace.

All analyses work on the unified :class:`~qnx_trace.events.Trace` model, so
they run identically on binary ``.kev`` input and on ``traceprinter`` text.

Analyses
--------
* **Scheduling latency** — for every thread, the time between becoming
  ``THREADY`` and actually running (``THRUNNING``).  Worst case, mean, p95.
* **Priority inversion** — windows in which a ready thread waits while a
  lower-priority thread runs on some CPU.  On an SMP system this is only an
  inversion when a CPU executes lower-priority work while the higher-priority
  thread is still waiting (if every CPU runs equal-or-higher-priority work,
  the wait is ordinary contention, not inversion).
* **ISR / DPC time** — time CPUs spend in interrupt context (``THINTR``
  state), interrupt delivery counts, and run time of interrupt service
  threads (ISTs, from ``IST_ATTACH``).
* **Deadline misses** — for threads configured with a period/deadline
  (JSON config), each job's response time (activation to completion) is
  compared with its deadline.  Without a config, the analyser still
  estimates each thread's activation period and jitter automatically.
* **CPU utilisation** — per-CPU busy/idle split; the idle thread is the
  priority-0 thread of ``procnto`` (pid 1).

Timestamps are cycle counts; every duration is also reported in
microseconds using ``TRACE_CYCLES_PER_SEC`` when the header provides it.
"""

from __future__ import annotations

import json
import statistics
from collections import defaultdict

from .events import BLOCKED_STATES, RUNNING_STATES

# Minimum inversion window worth reporting (cycles are converted with the
# trace's cycles/sec; default 1 us filters timestamp-quantisation noise).
DEFAULT_MIN_INVERSION_US = 1.0
# Inversions at/above this duration are flagged as notable findings.
DEFAULT_NOTABLE_INVERSION_US = 50.0


def _us(trace, cycles):
    secs = trace.seconds(cycles)
    return None if secs is None else secs * 1e6


class ThreadInfo:
    """Reconstructed state of one thread."""

    def __init__(self, pid, tid):
        self.pid = pid
        self.tid = tid
        self.priority = None  # last priority seen (display only)
        self.policy = None
        self.run_time = 0          # cycles in THRUNNING (from CPU timeline)
        self.intr_time = 0         # cycles in THINTR (from CPU timeline)
        # (start, end, duration, priority_at_ready, cpu) — priority is the
        # thread's priority at the moment it became ready, because QNX
        # priority inheritance changes a thread's priority over time; cpu
        # is the CPU the THREADY event was recorded on (the runqueue the
        # thread waited on — QNX dispatches per-CPU runqueues, and threads
        # are commonly pinned to one CPU).
        self.ready_waits = []
        self.activations = []      # timestamps of THREADY after a block
        self.state_intervals = []  # (start, end, state, cpu)
        self.jobs = []             # (activation, completion, response) cycles
        self.ever_blocked = False
        self.has_intr = False

    @property
    def key(self):
        return (self.pid, self.tid)

    def is_kernel_pseudo_thread(self, trace):
        """True for procnto's interrupt/idle pseudo-threads.

        The idle, IPI and clock threads of pid 1 are not ordinary
        schedulable threads: their THREADY/THRUNNING transitions do not
        delimit real execution (an IPI thread can sit "ready" for
        milliseconds while its CPU idles — it only runs when its interrupt
        fires).  Including them in latency/inversion analysis produces
        false findings, so they are excluded.

        Detected by name when thread names are known (``idle_cpu_*``,
        ``ipi_cpu_*``, ``clock_cpu_*``), with a behavioural fallback: a
        pid-1 thread at priority 0 or >= 254 that never enters a blocked
        state.  Real interrupt service threads block between interrupts
        (THRECEIVE on InterruptWait), so they are not caught by the
        fallback.
        """
        if self.pid != 1:
            return False
        name = trace.thread_names.get(self.key, "")
        if name.startswith(("idle_cpu_", "ipi_cpu_", "clock_cpu_")):
            return True
        if self.priority is not None and (self.priority == 0
                                          or self.priority >= 254):
            return not self.ever_blocked
        return False


class Analysis:
    """All analysis results for one trace (JSON-serialisable via ``to_dict``)."""

    def __init__(self, trace, deadlines=None, min_inversion_us=None,
                 notable_inversion_us=None):
        self.trace = trace
        self.deadlines = deadlines or {}
        self.min_inversion_us = (DEFAULT_MIN_INVERSION_US
                                 if min_inversion_us is None
                                 else min_inversion_us)
        self.notable_inversion_us = (DEFAULT_NOTABLE_INVERSION_US
                                     if notable_inversion_us is None
                                     else notable_inversion_us)
        self.threads = {}          # (pid, tid) -> ThreadInfo
        self.cpu_runs = defaultdict(list)  # cpu -> [(start, end, thread, state)]
        self.cpu_idle = {}         # cpu -> idle cycles
        self.cpu_total = {}        # cpu -> observed cycles
        self.inversions = []       # dicts, see _detect_inversions
        self.interrupts = {}       # intr_id -> {count, cpus}
        self.intr_time_total = 0   # cycles in THINTR across CPUs
        self.intr_time_by_cpu = {}
        self.ist_run_time = {}     # (pid, tid) -> cycles
        self.deadline_results = {}  # thread key -> result dict
        self.periodicity = {}      # thread key -> result dict
        self.findings = []         # plain-English finding dicts
        self._run()

    # -- reconstruction -------------------------------------------------
    def _thread(self, pid, tid):
        key = (pid, tid)
        info = self.threads.get(key)
        if info is None:
            info = ThreadInfo(pid, tid)
            self.threads[key] = info
        return info

    def _run(self):
        self._reconstruct()
        self._detect_inversions()
        self._analyse_interrupts()
        self._analyse_deadlines()
        self._analyse_periodicity()
        self._build_findings()

    def _reconstruct(self):
        """Walk THREAD events building per-thread state and per-CPU runs.

        Two passes: per-thread state (ready waits with event-time
        priorities, activations, jobs) and the per-CPU run timeline
        (THRUNNING/THINTR segments bounded by the next event on the same
        CPU, carrying the priority at segment start).  Run/intr times are
        derived from the CPU timeline, not from per-thread intervals:
        interrupt-context threads (IPI/clock) have sparse state events, so
        their per-thread THINTR intervals would span the whole trace.
        """
        thread_events = [e for e in self.trace.events
                         if e.cls == "THREAD" and e.thread is not None]
        # Pass 1: per-thread state machine (events sorted by timestamp).
        by_thread = defaultdict(list)
        for ev in thread_events:
            by_thread[ev.thread].append(ev)
        for key, evs in by_thread.items():
            evs.sort(key=lambda e: e.timestamp)
            info = self._thread(*key)
            prev_state = None
            prev_ts = None
            prev_cpu = None
            ready_since = None
            ready_prio = None
            ready_cpu = None
            job_activation = None
            ran_since_activation = False
            for ev in evs:
                state = ev.name
                if ev.priority is not None:
                    info.priority = ev.priority
                if ev.policy is not None:
                    info.policy = ev.policy
                if state == "THINTR":
                    info.has_intr = True
                if state in BLOCKED_STATES:
                    info.ever_blocked = True
                if prev_state is not None and prev_ts is not None:
                    info.state_intervals.append(
                        (prev_ts, ev.timestamp, prev_state, prev_cpu))
                    if prev_state == "THREADY" and ready_since is not None:
                        info.ready_waits.append(
                            (ready_since, ev.timestamp,
                             ev.timestamp - ready_since, ready_prio,
                             ready_cpu))
                if state == "THREADY":
                    ready_since = ev.timestamp
                    ready_prio = ev.priority
                    ready_cpu = ev.cpu
                    if prev_state in BLOCKED_STATES or prev_state is None:
                        info.activations.append(ev.timestamp)
                        if job_activation is None:
                            job_activation = ev.timestamp
                            ran_since_activation = False
                elif state in RUNNING_STATES:
                    if ready_since is not None:
                        ready_since = None  # wait closed above
                    ran_since_activation = True
                elif state in BLOCKED_STATES:
                    if ready_since is not None:
                        # Ready, then blocked without running: cancelled wait.
                        ready_since = None
                    if job_activation is not None and ran_since_activation:
                        info.jobs.append((job_activation, ev.timestamp,
                                          ev.timestamp - job_activation))
                        job_activation = None
                prev_state, prev_ts, prev_cpu = state, ev.timestamp, ev.cpu
            if prev_state is not None and prev_ts is not None:
                end = self.trace.end_time
                info.state_intervals.append((prev_ts, end, prev_state, prev_cpu))

        # Pass 2: per-CPU run timeline with event-time priorities.
        by_cpu = defaultdict(list)
        for ev in thread_events:
            if ev.name in RUNNING_STATES:
                by_cpu[ev.cpu].append(ev)
        for cpu, evs in sorted(by_cpu.items()):
            evs.sort(key=lambda e: e.timestamp)
            runs = self.cpu_runs[cpu]
            for i, ev in enumerate(evs):
                end = evs[i + 1].timestamp if i + 1 < len(evs) \
                    else self.trace.end_time
                runs.append((ev.timestamp, end, ev.thread, ev.name,
                             ev.priority))
                info = self.threads.get(ev.thread)
                if info is not None:
                    if ev.name == "THRUNNING":
                        info.run_time += end - ev.timestamp
                    elif ev.name == "THINTR":
                        info.intr_time += end - ev.timestamp
            if evs:
                self.cpu_total[cpu] = evs[-1].timestamp - evs[0].timestamp \
                    if len(evs) > 1 else 0
                idle = sum(e - s for (s, e, t, _st, _p) in runs
                           if self._is_idle(t))
                self.cpu_idle[cpu] = idle

    def _is_idle(self, thread):
        """Idle threads: priority-0 threads of procnto (pid 1)."""
        if thread is None:
            return False
        info = self.threads.get(thread)
        return thread[0] == 1 and info is not None and info.priority == 0

    # -- priority inversion ---------------------------------------------
    def _detect_inversions(self):
        """Detect priority-inversion windows.

        For each ready wait of a thread H (priority p, from the THREADY
        event itself — priorities change over time under inheritance), the
        inversion is the measure of instants inside the wait during which
        H's own CPU (the CPU the THREADY event was recorded on) ran a
        thread with priority below p.  Other CPUs are irrelevant: QNX
        dispatches per-CPU runqueues and threads are commonly pinned, so
        low-priority work on another CPU does not delay H.  If H's CPU was
        busy with equal-or-higher-priority work the whole time, the wait
        is ordinary contention, not inversion.  Kernel pseudo-threads
        (idle/IPI/clock) are excluded as waiters — their ready waits are
        not real scheduling waits.
        """
        min_cycles = self._us_to_cycles(self.min_inversion_us)
        for key, info in self.threads.items():
            if info.is_kernel_pseudo_thread(self.trace):
                continue
            for (start, end, _dur, prio, cpu) in info.ready_waits:
                if prio is None:
                    continue  # fast-mode traces have no priorities
                if end - start < min_cycles:
                    continue
                violation = []  # (start, end) instants of inversion
                blockers = {}   # thread -> overlap cycles
                for (rs, re, rthread, _st, rprio) in self.cpu_runs.get(cpu, []):
                    if re <= start or rs >= end:
                        continue
                    if rthread is None or rthread == key:
                        continue
                    if rprio is None or rprio >= prio:
                        continue
                    if self._is_idle(rthread):
                        continue  # idle time is not inversion
                    rinfo = self.threads.get(rthread)
                    if (rinfo is not None and
                            rinfo.is_kernel_pseudo_thread(self.trace)):
                        continue
                    lo, hi = max(rs, start), min(re, end)
                    if hi > lo:
                        violation.append((lo, hi))
                        blockers[rthread] = blockers.get(rthread, 0) + \
                            (hi - lo)
                if not blockers:
                    continue
                inv_cycles = _union_measure(violation)
                if inv_cycles < min_cycles:
                    continue
                worst = max(blockers.items(), key=lambda kv: kv[1])
                self.inversions.append({
                    "thread": key,
                    "priority": prio,
                    "cpu": cpu,
                    "start": start,
                    "end": end,
                    "duration_cycles": end - start,
                    "duration_us": _us(self.trace, end - start),
                    "inversion_cycles": inv_cycles,
                    "inversion_us": _us(self.trace, inv_cycles),
                    "blockers": [
                        {"thread": t,
                         "priority": self.threads[t].priority,
                         "overlap_cycles": c,
                         "overlap_us": _us(self.trace, c)}
                        for t, c in sorted(blockers.items(),
                                           key=lambda kv: -kv[1])],
                    "worst_blocker": worst[0],
                })
        self.inversions.sort(key=lambda inv: -inv["inversion_cycles"])

    def _us_to_cycles(self, us):
        cps = self.trace.cycles_per_sec
        if cps is None:
            return 0
        return int(us * cps / 1e6)

    # -- interrupts ------------------------------------------------------
    def _analyse_interrupts(self):
        counts = defaultdict(lambda: {"count": 0, "cpus": set()})
        for ev in self.trace.events:
            if ev.cls == "INTERRUPT" and ev.name in ("INT_DELIVER", "INT_ENTR"):
                intr_id = ev.params.get("intr_id")
                if intr_id is None:
                    intr_id = ev.args.get("intr_id", "?")
                counts[intr_id]["count"] += 1
                counts[intr_id]["cpus"].add(ev.cpu)
        self.interrupts = {k: {"count": v["count"],
                               "cpus": sorted(v["cpus"])}
                           for k, v in counts.items()}
        for cpu, runs in self.cpu_runs.items():
            total = sum(e - s for (s, e, _t, st, _p) in runs if st == "THINTR")
            self.intr_time_by_cpu[cpu] = total
            self.intr_time_total += total
        for _key, thread in self.trace.ist_threads.items():
            info = self.threads.get(thread)
            if info is not None:
                self.ist_run_time[thread] = info.run_time

    # -- deadlines --------------------------------------------------------
    def _analyse_deadlines(self):
        for spec in self.deadlines.get("threads", []):
            key = self._resolve_deadline_thread(spec)
            if key is None:
                continue
            info = self.threads.get(key)
            if info is None or not info.jobs:
                self.deadline_results[key] = {
                    "spec": spec, "jobs": 0, "misses": 0,
                    "worst_response_us": None, "note": "no jobs observed"}
                continue
            deadline_us = spec.get("deadline_us")
            misses = []
            worst = 0
            for (act, comp, resp) in info.jobs:
                resp_us = _us(self.trace, resp)
                if resp_us is not None:
                    worst = max(worst, resp_us)
                    if deadline_us is not None and resp_us > deadline_us:
                        misses.append({"activation": act, "completion": comp,
                                       "response_us": resp_us})
            self.deadline_results[key] = {
                "spec": spec,
                "jobs": len(info.jobs),
                "misses": len(misses),
                "worst_response_us": worst if info.jobs else None,
                "miss_list": misses[:10],
            }

    def _resolve_deadline_thread(self, spec):
        if "pid" in spec and "tid" in spec:
            return (int(spec["pid"]), int(spec["tid"]))
        name = spec.get("thread_name") or spec.get("name")
        if name:
            for key, tname in self.trace.thread_names.items():
                if tname == name:
                    return key
            for pid, pname in self.trace.process_names.items():
                if pname == name:
                    for key in self.threads:
                        if key[0] == pid:
                            return key
        return None

    # -- automatic periodicity -------------------------------------------
    def _analyse_periodicity(self):
        for key, info in self.threads.items():
            acts = info.activations
            if len(acts) < 5:
                continue
            intervals = [b - a for a, b in zip(acts, acts[1:])]
            intervals = [i for i in intervals if i > 0]
            if len(intervals) < 4:
                continue
            median = statistics.median(intervals)
            if median == 0:
                continue
            jitter = max(abs(i - median) for i in intervals)
            # A thread is "periodic" when most intervals cluster near the
            # median (within 10%); otherwise the estimate is not meaningful.
            clustered = sum(1 for i in intervals
                            if abs(i - median) <= 0.10 * median)
            if clustered < 0.8 * len(intervals):
                continue
            self.periodicity[key] = {
                "activations": len(acts),
                "period_us": _us(self.trace, median),
                "jitter_us": _us(self.trace, jitter),
                "min_interval_us": _us(self.trace, min(intervals)),
                "max_interval_us": _us(self.trace, max(intervals)),
            }

    # -- findings ---------------------------------------------------------
    def _build_findings(self):
        tr = self.trace
        # Worst scheduling latency overall (excluding kernel pseudo-threads,
        # whose ready waits are not real scheduling waits).
        worst = None
        for key, info in self.threads.items():
            if info.is_kernel_pseudo_thread(tr):
                continue
            for (s, e, d, _p, _c) in info.ready_waits:
                if worst is None or d > worst[0]:
                    worst = (d, key, s, e)
        if worst is not None:
            d, key, _s, _e = worst
            self.findings.append({
                "severity": "info",
                "kind": "worst_latency",
                "text": (f"Worst scheduling latency: thread "
                         f"{tr.thread_label(*key)} waited "
                         f"{_fmt_us(_us(tr, d))} between becoming ready and "
                         f"running."),
                "duration_us": _us(tr, d),
                "thread": key,
            })
        # Notable inversions (ranked by inversion time, not wait time).
        notable = [inv for inv in self.inversions
                   if inv["inversion_us"] is not None
                   and inv["inversion_us"] >= self.notable_inversion_us]
        for inv in notable[:10]:
            blocker = inv["worst_blocker"]
            self.findings.append({
                "severity": ("warning" if inv["inversion_us"] < 1000
                             else "critical"),
                "kind": "priority_inversion",
                "text": (f"Priority inversion: thread "
                         f"{tr.thread_label(*inv['thread'])} "
                         f"(priority {inv['priority']}) waited "
                         f"{_fmt_us(inv['duration_us'])} to be scheduled on "
                         f"CPU {inv['cpu']}, of which "
                         f"{_fmt_us(inv['inversion_us'])} was spent "
                         f"while lower-priority thread "
                         f"{tr.thread_label(*blocker)} "
                         f"(priority {self.threads[blocker].priority}) ran "
                         f"on that CPU."),
                "duration_us": inv["duration_us"],
                "inversion_us": inv["inversion_us"],
                "thread": inv["thread"],
                "blocker": blocker,
            })
        # Deadline misses.
        for key, res in self.deadline_results.items():
            if res["misses"]:
                self.findings.append({
                    "severity": "critical",
                    "kind": "deadline_miss",
                    "text": (f"Deadline miss: thread "
                             f"{tr.thread_label(*key)} missed its "
                             f"{res['spec'].get('deadline_us')} us deadline "
                             f"{res['misses']} time(s) in {res['jobs']} jobs "
                             f"(worst response "
                             f"{_fmt_us(res['worst_response_us'])})."),
                    "thread": key,
                    "misses": res["misses"],
                })
        # Interrupt load.
        if self.intr_time_total and tr.duration_cycles:
            pct = 100.0 * self.intr_time_total / (
                tr.duration_cycles * max(1, len(self.cpu_runs)))
            if pct > 5.0:
                self.findings.append({
                    "severity": "warning",
                    "kind": "interrupt_load",
                    "text": (f"High interrupt load: CPUs spent {pct:.1f}% of "
                             f"the trace in interrupt context (THINTR)."),
                    "percent": pct,
                })

    # -- serialisation ----------------------------------------------------
    def to_dict(self):
        tr = self.trace
        threads = {}
        for key, info in sorted(self.threads.items()):
            waits = [d for (_s, _e, d, _p, _c) in info.ready_waits]
            blocked = {}
            for (s, e, st, _cpu) in info.state_intervals:
                if st in BLOCKED_STATES:
                    slot = blocked.setdefault(st, {"total": 0, "count": 0,
                                                   "worst": 0})
                    slot["total"] += e - s
                    slot["count"] += 1
                    slot["worst"] = max(slot["worst"], e - s)
            threads[f"{key[0]}:{key[1]}"] = {
                "label": tr.thread_label(*key),
                "priority": info.priority,
                "policy": info.policy,
                "run_time_us": _us(tr, info.run_time),
                "intr_time_us": _us(tr, info.intr_time),
                "ready_waits": len(waits),
                "worst_latency_us": _us(tr, max(waits)) if waits else None,
                "mean_latency_us": (_us(tr, sum(waits) / len(waits))
                                    if waits else None),
                "activations": len(info.activations),
                "jobs": len(info.jobs),
                "blocked_us": {
                    st: {"total_us": _us(tr, v["total"]),
                         "count": v["count"],
                         "worst_us": _us(tr, v["worst"])}
                    for st, v in sorted(blocked.items())
                },
            }
        return {
            "source": tr.source,
            "header": tr.header.raw,
            "events": len(tr.events),
            "duration_us": _us(tr, tr.duration_cycles),
            "cycles_per_sec": tr.cycles_per_sec,
            "cpu_count": tr.header.cpu_count,
            "threads": threads,
            "cpu": {
                str(cpu): {
                    "total_us": _us(tr, self.cpu_total.get(cpu, 0)),
                    "idle_us": _us(tr, self.cpu_idle.get(cpu, 0)),
                    "intr_time_us": _us(tr, self.intr_time_by_cpu.get(cpu, 0)),
                    "utilisation_pct": (
                        100.0 * (self.cpu_total.get(cpu, 0)
                                 - self.cpu_idle.get(cpu, 0))
                        / self.cpu_total[cpu]
                        if self.cpu_total.get(cpu) else None),
                }
                for cpu in sorted(self.cpu_runs)
            },
            "inversions": [
                {**inv,
                 "thread": f"{inv['thread'][0]}:{inv['thread'][1]}",
                 "thread_label": tr.thread_label(*inv["thread"]),
                 "worst_blocker": (f"{inv['worst_blocker'][0]}:"
                                   f"{inv['worst_blocker'][1]}"),
                 "worst_blocker_label": tr.thread_label(*inv["worst_blocker"]),
                 "blockers": [
                     {**b,
                      "thread": f"{b['thread'][0]}:{b['thread'][1]}",
                      "label": tr.thread_label(*b["thread"])}
                     for b in inv["blockers"]]}
                for inv in self.inversions
            ],
            "interrupts": self.interrupts,
            "intr_time_total_us": _us(tr, self.intr_time_total),
            "ist_run_time_us": {
                f"{k[0]}:{k[1]}": _us(tr, v)
                for k, v in self.ist_run_time.items()
            },
            "deadlines": {
                f"{k[0]}:{k[1]}": v
                for k, v in self.deadline_results.items()
            },
            "periodicity": {
                f"{k[0]}:{k[1]}": {**v, "label": tr.thread_label(*k)}
                for k, v in self.periodicity.items()
            },
            "findings": [
                {k: (f"{v[0]}:{v[1]}" if isinstance(v, tuple) else v)
                 for k, v in f.items()}
                for f in self.findings
            ],
        }


def _union_measure(intervals):
    """Total measure of a list of (start, end) intervals (merged)."""
    if not intervals:
        return 0
    total = 0
    cur_s, cur_e = None, None
    for s, e in sorted(intervals):
        if cur_s is None:
            cur_s, cur_e = s, e
        elif s <= cur_e:
            cur_e = max(cur_e, e)
        else:
            total += cur_e - cur_s
            cur_s, cur_e = s, e
    total += cur_e - cur_s
    return total


def _fmt_us(us):
    if us is None:
        return "?"
    if us < 1:
        return f"{us * 1000:.0f} ns"
    if us < 1000:
        return f"{us:.1f} us"
    return f"{us / 1000:.2f} ms"


def load_deadlines(path):
    """Load a deadline config JSON file (see docs/deadlines.md)."""
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)
