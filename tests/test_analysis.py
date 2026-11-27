"""Unit tests for the analysis engine (synthetic traces).

Builds small in-memory traces with a known scheduling story and checks
latency, CPU-aware inversion detection, deadline misses and the
kernel-pseudo-thread exclusion.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from qnx_trace.analysis import Analysis
from qnx_trace.events import Event, Trace, TraceHeader

CPS = 1_000_000  # 1 cycle = 1 us, for readable expectations


def _ev(ts, cpu, name, pid, tid, prio=None, cls="THREAD"):
    params = {"pid": str(pid), "tid": str(tid)}
    if prio is not None:
        params["priority"] = str(prio)
        params["policy"] = "2"
    return Event(timestamp=ts, cpu=cpu, cls=cls, name=name, params=params)


def _trace(events):
    header = TraceHeader(raw={"TRACE_CYCLES_PER_SEC": str(CPS),
                              "TRACE_CPU_NUM": "2"})
    return Trace(header=header, events=sorted(events, key=lambda e: e.timestamp))


def _named(trace, names):
    trace.thread_names.update(names)
    return trace


def test_worst_latency():
    # Thread A (pid 10, tid 1) becomes ready at t=100, runs at t=300.
    tr = _trace([
        _ev(0, 0, "THRUNNING", 1, 1, 0),       # idle
        _ev(100, 0, "THREADY", 10, 1, 20),
        _ev(300, 0, "THRUNNING", 10, 1, 20),
        _ev(400, 0, "THRECEIVE", 10, 1, 20),
        _ev(500, 0, "THRUNNING", 1, 1, 0),
    ])
    a = Analysis(tr)
    info = a.threads[(10, 1)]
    assert len(info.ready_waits) == 1
    assert info.ready_waits[0][2] == 200  # 200 cycles = 200 us at 1 MHz
    d = a.to_dict()
    assert d["threads"]["10:1"]["worst_latency_us"] == 200.0


def test_inversion_detected_only_on_own_cpu():
    # High-priority H (prio 50) waits on CPU 0 while low-priority L (prio 10)
    # runs on CPU 0 -> inversion.  The same wait with L on CPU 1 is not.
    def build(low_cpu):
        return _trace([
            _ev(0, 0, "THRUNNING", 1, 1, 0),
            _ev(0, 1, "THRUNNING", 1, 2, 0),
            _ev(100, 0, "THREADY", 10, 1, 50),      # H ready on CPU 0
            _ev(100, low_cpu, "THRUNNING", 20, 1, 10),  # L runs
            _ev(300, 0, "THRUNNING", 10, 1, 50),    # H finally runs
            _ev(400, 0, "THRECEIVE", 10, 1, 50),
            _ev(400, low_cpu, "THRECEIVE", 20, 1, 10),
            _ev(500, 0, "THRUNNING", 1, 1, 0),
            _ev(500, 1, "THRUNNING", 1, 2, 0),
        ])
    a_same = Analysis(build(0))
    assert len(a_same.inversions) == 1
    assert a_same.inversions[0]["inversion_us"] == 200.0
    assert a_same.inversions[0]["worst_blocker"] == (20, 1)
    a_other = Analysis(build(1))
    assert len(a_other.inversions) == 0


def test_event_time_priority_inheritance():
    # Holder H is boosted from 10 to 50 while it runs; waiter W (prio 50)
    # must NOT see an inversion for the boosted interval.
    tr = _trace([
        _ev(0, 0, "THRUNNING", 1, 1, 0),
        _ev(100, 0, "THREADY", 10, 1, 50),      # W ready, prio 50
        _ev(100, 0, "THRUNNING", 20, 1, 10),    # holder runs at prio 10
        _ev(150, 0, "THRUNNING", 20, 1, 50),    # holder boosted to 50
        _ev(300, 0, "THRUNNING", 10, 1, 50),    # W runs
        _ev(400, 0, "THRECEIVE", 10, 1, 50),
        _ev(400, 0, "THRECEIVE", 20, 1, 50),
        _ev(500, 0, "THRUNNING", 1, 1, 0),
    ])
    a = Analysis(tr)
    assert len(a.inversions) == 1
    # Only 100..150 (50 us) was inverted; 150..300 the holder ran at 50.
    assert a.inversions[0]["inversion_us"] == 50.0


def test_kernel_pseudo_threads_excluded():
    # procnto's idle thread sits "ready" for a long time; it is not a real
    # schedulable thread and must not appear in latency/inversion results.
    tr = _named(_trace([
        _ev(0, 0, "THRUNNING", 1, 1, 0),
        _ev(100, 0, "THREADY", 1, 5, 0),        # idle_cpu_0 "ready"
        _ev(900, 0, "THRUNNING", 1, 5, 0),
        _ev(1000, 0, "THRUNNING", 1, 1, 0),
    ]), {(1, 5): "idle_cpu_0"})
    a = Analysis(tr)
    assert a.threads[(1, 5)].is_kernel_pseudo_thread(tr)
    assert len(a.inversions) == 0
    # The 800 us "wait" of the idle thread must not surface as a finding:
    # no real thread waited at all, so there is no worst-latency finding.
    assert not any(f["kind"] == "worst_latency" for f in a.findings)


def test_deadline_miss():
    # Thread J activates at 100, blocks at 350 -> response 250 us > 200.
    tr = _trace([
        _ev(0, 0, "THRUNNING", 1, 1, 0),
        _ev(100, 0, "THREADY", 10, 1, 20),
        _ev(120, 0, "THRUNNING", 10, 1, 20),
        _ev(350, 0, "THRECEIVE", 10, 1, 20),
        _ev(500, 0, "THRUNNING", 1, 1, 0),
    ])
    a = Analysis(tr, deadlines={"threads": [
        {"pid": 10, "tid": 1, "deadline_us": 200}]})
    res = a.deadline_results[(10, 1)]
    assert res["jobs"] == 1
    assert res["misses"] == 1
    assert res["worst_response_us"] == 250.0
    assert any(f["kind"] == "deadline_miss" for f in a.findings)


def test_deadline_by_thread_name():
    tr = _named(_trace([
        _ev(0, 0, "THRUNNING", 1, 1, 0),
        _ev(100, 0, "THREADY", 10, 1, 20),
        _ev(120, 0, "THRUNNING", 10, 1, 20),
        _ev(150, 0, "THRECEIVE", 10, 1, 20),
        _ev(500, 0, "THRUNNING", 1, 1, 0),
    ]), {(10, 1): "rt_worker"})
    a = Analysis(tr, deadlines={"threads": [
        {"thread_name": "rt_worker", "deadline_us": 200}]})
    res = a.deadline_results[(10, 1)]
    assert res["jobs"] == 1 and res["misses"] == 0


def test_interrupt_time():
    tr = _trace([
        _ev(0, 0, "THRUNNING", 1, 1, 0),
        _ev(100, 0, "THINTR", 1, 7, 255),
        _ev(130, 0, "THRUNNING", 1, 1, 0),
        _ev(500, 0, "THRUNNING", 1, 1, 0),
    ])
    a = Analysis(tr)
    assert a.intr_time_by_cpu[0] == 30
    assert a.intr_time_total == 30
