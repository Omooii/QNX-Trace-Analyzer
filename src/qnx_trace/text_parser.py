"""Parser for ``traceprinter`` text output.

traceprinter prints one event per line::

    t:0x4df2976264c CPU:00 THREAD          :THRUNNING          pid:1 tid:3 priority:255 policy:8

followed by zero or more right-aligned ``key:value`` continuation lines for
events with arguments (kernel calls, process creation, ...).  A header block
precedes the `` -- KERNEL EVENTS -- `` marker and carries ``KEY:: value``
lines (``TRACE_CYCLES_PER_SEC``, ``TRACE_CPU_NUM``, ...).

Format variants handled here (seen in real traces and QNX docs):

* wide mode (``tracelogger -w``): THREAD lines carry ``priority:``/``policy:``;
  fast mode omits them;
* KER_EXIT names are sometimes truncated relative to KER_CALL
  (``SYNC_CONDVAR_SIG/83`` vs ``SYNC_CONDVAR_SIGNAL/83``) — callers should
  pair calls/exits by the ``/NN`` number, see :meth:`Event.kernel_call_number`;
* ``CONTROL :BUFFER`` params use ``key = value`` form, most others ``key:value``;
* ``USREVENT`` lines print as ``USREVENT:EVENT:12, d0:26 d1:1975`` (no space
  before the colon);
* continuation keys may contain ``->`` and parentheses
  (``itime->interval_nsec(nsec):0``) and may start at column 0.

Unparseable lines are collected as warnings (with line numbers) instead of
aborting the parse — a trace with a few unknown lines is still analysable.
"""

from __future__ import annotations

import re

from .events import Event, Trace, TraceHeader

_EVENT_RE = re.compile(
    r"^t:0x([0-9a-fA-F]+)\s+CPU:(\d+)\s+([A-Z_]+)\s*:([^\s,]+),?\s*(.*)$"
)
_HEADER_KV_RE = re.compile(r"^\s*([A-Z][A-Z0-9_]+)::\s*(.*?)\s*$")
_VERSION_RE = re.compile(r"^(TRACEPRINTER|TRACEPARSER LIBRARY) version (\S+)\s*$")
_KV_COLON_RE = re.compile(r"(\S+?):(\S+)")
_KV_EQUALS_RE = re.compile(r"(\S+?)\s*=\s*([^,\s]+)")

_EVENTS_MARKER = "KERNEL EVENTS"


def _parse_params(text):
    """Parse inline ``key:value`` / ``key = value`` params into a dict."""
    params = {}
    if not text:
        return params
    rest = text
    for m in _KV_EQUALS_RE.finditer(text):
        params[m.group(1)] = m.group(2)
    # Remove the equals-pairs so their values are not re-parsed as colon pairs.
    rest = _KV_EQUALS_RE.sub(" ", rest)
    for m in _KV_COLON_RE.finditer(rest):
        params.setdefault(m.group(1), m.group(2))
    return params


def _parse_continuation(line):
    """Parse one continuation line (``key:value``) or return None."""
    if ":" not in line:
        return None
    key, _, value = line.strip().partition(":")
    key = key.strip()
    value = value.strip()
    if not key:
        return None
    return key, value


class TextParseResult:
    def __init__(self, trace, warnings):
        self.trace = trace
        self.warnings = warnings


def parse_text(lines, source=""):
    """Parse traceprinter text from an iterable of lines.

    Returns a :class:`TextParseResult` with ``.trace`` (a :class:`Trace`)
    and ``.warnings`` (list of ``(line_number, line)`` for lines that could
    not be understood).
    """
    header_raw = {}
    events = []
    warnings = []
    in_events = False
    current = None  # most recent event, for continuation lines

    for lineno, raw_line in enumerate(lines, start=1):
        line = raw_line.rstrip("\n")
        if not line.strip():
            continue
        if line.lstrip().startswith("#"):
            # Not traceprinter output, but tolerated so annotated excerpts
            # (e.g. the samples shipped with this project) still parse.
            continue
        if _EVENTS_MARKER in line and line.strip().startswith("--"):
            in_events = True
            current = None
            continue

        m = _EVENT_RE.match(line)
        if m:
            in_events = True
            timestamp = int(m.group(1), 16)
            cpu = int(m.group(2))
            cls = m.group(3)
            name = m.group(4)
            if cls == "SYSTEM" and name == "SLOG2":
                # SLOG2 lines carry a free-form formatted log message
                # ("FA usbdi_client_connect(62)[tid:7]: pid 163853 ...")
                # which is not key:value data; keep it verbatim instead of
                # mangling it into bogus keys.
                current = Event(timestamp=timestamp, cpu=cpu, cls=cls,
                                name=name,
                                args={"message": m.group(5).strip()})
                events.append(current)
                continue
            params = _parse_params(m.group(5))
            current = Event(timestamp=timestamp, cpu=cpu, cls=cls, name=name,
                            params=params)
            events.append(current)
            continue

        if not in_events:
            hm = _HEADER_KV_RE.match(line)
            if hm:
                header_raw[hm.group(1)] = hm.group(2)
                continue
            vm = _VERSION_RE.match(line.strip())
            if vm:
                key = vm.group(1).replace(" ", "_") + "_VERSION"
                header_raw[key] = vm.group(2)
                continue
            if line.strip().startswith("--"):
                continue
            warnings.append((lineno, line))
            continue

        # Inside the event section: a continuation line of the previous event.
        if current is not None:
            parsed = _parse_continuation(line)
            if parsed is not None:
                current.args[parsed[0]] = parsed[1]
                continue
            if current.args:
                # No colon: a multi-line payload continuation, e.g. a message
                # buffer whose quoted contents span lines (rmsg[0]:"7 ...).
                last_key = next(reversed(current.args))
                current.args[last_key] += "\n" + line.strip()
                continue
        warnings.append((lineno, line))

    trace = Trace(header=TraceHeader(raw=header_raw), events=events,
                  source=source)
    _extract_names(trace)
    return TextParseResult(trace, warnings)


def _extract_names(trace):
    """Fill process/thread names and IST threads from PROCESS/SYSTEM events."""
    for ev in trace.events:
        if ev.cls == "PROCESS" and ev.name == "PROCCREATE_NAME":
            pid = ev.args.get("pid")
            name = ev.args.get("name")
            if pid is not None and name:
                try:
                    trace.process_names[int(pid)] = name
                except ValueError:
                    pass
        elif ev.cls == "PROCESS" and ev.name == "PROCTHREAD_NAME":
            pid = ev.args.get("pid")
            tid = ev.args.get("tid")
            name = ev.args.get("name")
            if pid is not None and tid is not None and name:
                try:
                    trace.thread_names[(int(pid), int(tid))] = name
                except ValueError:
                    pass
        elif ev.cls == "SYSTEM" and ev.name == "IST_ATTACH":
            intr_id = ev.params.get("intr_id")
            intr_cpu = ev.params.get("intr_cpu")
            if ev.thread is not None and intr_id is not None:
                try:
                    cpu = int(intr_cpu) if intr_cpu is not None else ev.cpu
                except ValueError:
                    cpu = ev.cpu
                trace.ist_threads[(cpu, intr_id)] = ev.thread


def parse_text_file(path):
    """Parse a traceprinter text file from disk."""
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return parse_text(fh, source=str(path))
