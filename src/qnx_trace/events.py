"""Unified event model shared by the .kev binary parser and the traceprinter
text parser.

A trace is a list of :class:`Event` objects in file order plus a
:class:`TraceHeader` with the capture metadata.  Timestamps are raw cycle
counts as recorded in the trace; converting to seconds needs
``cycles_per_sec`` from the header (``TRACE_CYCLES_PER_SEC``).

Thread states (``THREAD`` class) follow the QNX thread-state names as printed
by traceprinter: THRUNNING, THREADY, THRECEIVE, THREPLY, THSEM, THMUTEX,
THCONDVAR, THINTR, THNANOSLEEP, THCREATE, THDEAD, THDESTROY, THJOIN, THSEND,
THSEND_NOTIFY, THSIGSUSPEND, THSIGWAITINFO, THTRACEBUFFER, THMUON_MUTEX.
"""

from __future__ import annotations

from dataclasses import dataclass, field


# Thread states in which a thread is *not* running but is waiting for the CPU.
READY_STATES = frozenset({"THREADY"})

# Thread states in which a thread is blocked on something other than the CPU.
BLOCKED_STATES = frozenset({
    "THRECEIVE", "THREPLY", "THSEM", "THMUTEX", "THCONDVAR", "THNANOSLEEP",
    "THJOIN", "THSEND", "THSEND_NOTIFY", "THSIGSUSPEND", "THSIGWAITINFO",
    "THCREATE", "THDEAD", "THDESTROY", "THTRACEBUFFER", "THMUON_MUTEX",
})

# The thread is executing on a CPU (THINTR = executing interrupt-handler code).
RUNNING_STATES = frozenset({"THRUNNING", "THINTR"})


@dataclass
class Event:
    """One kernel trace event."""

    timestamp: int  # raw cycle count
    cpu: int
    cls: str  # event class: THREAD, KER_CALL, KER_EXIT, INTERRUPT, ...
    name: str  # event name within the class (for kernel calls: NAME/NN)
    params: dict = field(default_factory=dict)
    # Continuation/argument lines attached to the event (traceprinter text
    # prints multi-line kernel-call arguments); keys are the printed labels.
    args: dict = field(default_factory=dict)

    # -- convenience accessors for THREAD events -------------------------
    @property
    def pid(self):
        v = self.params.get("pid")
        return int(v) if v is not None else None

    @property
    def tid(self):
        v = self.params.get("tid")
        return int(v) if v is not None else None

    @property
    def priority(self):
        v = self.params.get("priority")
        return int(v) if v is not None else None

    @property
    def policy(self):
        v = self.params.get("policy")
        return int(v) if v is not None else None

    @property
    def thread(self):
        """(pid, tid) tuple, or None when the event carries no thread."""
        if self.pid is None or self.tid is None:
            return None
        return (self.pid, self.tid)

    @property
    def kernel_call_number(self):
        """Kernel-call number for KER_CALL/KER_EXIT events (``NAME/NN``)."""
        if self.cls in ("KER_CALL", "KER_EXIT") and "/" in self.name:
            try:
                return int(self.name.rsplit("/", 1)[1])
            except ValueError:
                return None
        return None


@dataclass
class TraceHeader:
    """Capture metadata from the .kev header / traceprinter header block."""

    raw: dict = field(default_factory=dict)

    @property
    def cycles_per_sec(self):
        v = self.raw.get("TRACE_CYCLES_PER_SEC")
        try:
            return int(v) if v is not None else None
        except ValueError:
            return None

    @property
    def cpu_count(self):
        v = self.raw.get("TRACE_CPU_NUM")
        try:
            return int(v) if v is not None else None
        except ValueError:
            return None

    @property
    def sys_release(self):
        return self.raw.get("TRACE_SYS_RELEASE")

    @property
    def trace_date(self):
        return self.raw.get("TRACE_DATE")

    @property
    def tracelogger_args(self):
        return self.raw.get("TRACE_TRACELOGGER_ARGS")

    @property
    def version(self):
        major = self.raw.get("TRACE_VER_MAJOR")
        minor = self.raw.get("TRACE_VER_MINOR")
        if major is None:
            return None
        return f"{major}.{minor}" if minor else major


@dataclass
class Trace:
    """A parsed trace: header + events + derived process/thread names."""

    header: TraceHeader
    events: list
    source: str = ""
    # pid -> process name (from PROCCREATE_NAME), (pid, tid) -> thread name
    process_names: dict = field(default_factory=dict)
    thread_names: dict = field(default_factory=dict)
    # (cpu, intr_id) -> IST thread (pid, tid) from IST_ATTACH
    ist_threads: dict = field(default_factory=dict)

    @property
    def cycles_per_sec(self):
        return self.header.cycles_per_sec

    def seconds(self, cycles):
        """Convert a cycle count to seconds, or None without a rate."""
        cps = self.cycles_per_sec
        if cps is None or cps == 0:
            return None
        return cycles / cps

    @property
    def start_time(self):
        return self.events[0].timestamp if self.events else None

    @property
    def end_time(self):
        return self.events[-1].timestamp if self.events else None

    @property
    def duration_cycles(self):
        if self.start_time is None:
            return 0
        return self.end_time - self.start_time

    def thread_label(self, pid, tid):
        """Human-readable label for a thread: 'name (pid:tid)' if known."""
        name = self.thread_names.get((pid, tid))
        proc = self.process_names.get(pid)
        if name:
            return f"{name} ({pid}:{tid})"
        if proc:
            return f"{proc} [{pid}:{tid}]"
        return f"{pid}:{tid}"
