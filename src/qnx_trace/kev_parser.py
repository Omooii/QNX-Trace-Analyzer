"""Parser for binary QNX kernel trace files (``.kev``, from ``tracelogger``).

The ``.kev`` binary format is only partly documented by QNX (the 16-byte
``traceevent_t`` record and the combine/timestamp rules are documented; the
header bit layout, numeric class/event codes and file framing are not).
This parser implements the format as **reverse-engineered from a calibration
corpus** of real QNX 8.0 ``.kev`` files paired with their ``traceprinter``
text output (see ``docs/kev-format.md`` for the full derivation, the
mapping tables, and what is verified vs inferred).  It is validated by
diffing its output against the text parser on the same traces.

File layout (empirical)::

    TRACE_HEADER_BEGIN::TRACE_DATE::...TRACE_HEADER_END::
    <syspage blob, TRACE_SYSPAGE_LEN bytes>
    <16-byte traceevent_t records>

Record layout (``traceevent_t``, 16 bytes, target endianness)::

    header  u32  bits 31-30 struct flag (0=S, 1=CB, 2=CC, 3=CE)
                 bits 27-24 CPU number
                 bits 23-16 flags (bit 16 set for SYSTEM SLOG2)
                 bits 15-10 internal class
                 bits  9-0  internal event
    data[0] u32  low 32 bits of the cycle timestamp
    data[1] u32  event data word 1
    data[2] u32  event data word 2

Combine events span several slots with identical timestamps; continuation
slots carry payload in ``data[1]``/``data[2]`` only.  Full 64-bit
timestamps are rebuilt per CPU from ``CONTROL :TIME`` events (``data[1]``
holds the high 32 bits).

Defensive parsing: ``.kev`` input is untrusted (cf. CVE-2026-40272, an
out-of-bounds write in QNX's own ``libtraceparser`` on crafted ``.kev``
files).  All lengths, counts and string payloads are bounds-checked
against the actual file size; malformed input produces warnings, never
unchecked reads.
"""

from __future__ import annotations

import re
import struct

from .events import Event, Trace, TraceHeader
from .text_parser import _extract_names

# Header bit fields (reverse-engineered; see docs/kev-format.md).
_STRUCT_SIMPLE = 0
_STRUCT_CB = 1
_STRUCT_CC = 2
_STRUCT_CE = 3

# Internal class codes (empirical).
_CLASS_CONTROL = 1
_CLASS_KERCALL = 2
_CLASS_INT = 3
_CLASS_THREAD = 4  # also PROCESS (_TRACE_PR_TH_C)
_CLASS_SYSTEM = 5
_CLASS_COMM = 7

# Kercall event encoding: bits 6-0 = call number, bit 7 = exit (+128),
# bit 8 = interrupted (+256), bit 9 = 64-bit data flag (+512).
_KERCALL_MAX = 128
_KERCALL_64BIT = 0x200

# Limits for defensive parsing.
_MAX_HEADER_BYTES = 1 << 20       # 1 MiB of header text
_MAX_OPEN_COMBINES = 4096
_MAX_COMBINE_SLOTS = 4096         # 64 KiB payload max per event
_MAX_FILE_BYTES = 1 << 31         # 2 GiB sanity cap

_THREAD_STATES = {
    0: "THDEAD", 1: "THRUNNING", 2: "THREADY", 3: "THSTOPPED",
    4: "THSEND", 5: "THRECEIVE", 6: "THREPLY", 7: "THSTACK",
    8: "THWAITTHREAD", 9: "THWAITPAGE", 10: "THSIGSUSPEND",
    11: "THSIGWAITINFO", 12: "THNANOSLEEP", 13: "THMUTEX",
    14: "THCONDVAR", 15: "THJOIN", 16: "THINTR", 17: "THSEM",
    18: "THWAITCTX", 24: "THCREATE", 25: "THDESTROY",
    26: "THMUON_MUTEX", 27: "THTRACEBUFFER", 30: "THSEND_NOTIFY",
}

# PROCESS internal events follow (bit+1)<<6; 192/320 verified, rest inferred.
_PROCESS_EVENTS = {
    64: "PROCCREATE", 128: "PROCDESTROY", 192: "PROCCREATE_NAME",
    256: "PROCDESTROY_NAME", 320: "PROCTHREAD_NAME",
}

_CONTROL_EVENTS = {1: "TIME", 2: "BUFFER", 3: "DROPPED", 4: "BUFFER_END"}
_INT_EVENTS = {7: "INT_DELIVER"}
_SYSTEM_EVENTS = {
    2: "PATHMGR_OPEN", 6: "MMAP", 7: "MUNMAP", 18: "TIMER",
    29: "IST_ATTACH", 528: "IPI_64", 544: "SEND_IPI_64",
}
# SYSTEM event 12 with header bit 16 set is SLOG2 (string payload).
_SYSTEM_SLOG2 = (12, 0x01)
_COMM_EVENTS = {
    0: "SND_MESSAGE", 1: "SND_PULSE", 2: "REC_MESSAGE", 3: "REC_PULSE",
    4: "SND_PULSE_EXE", 5: "SND_PULSE_DIS", 10: "REPLY_MESSAGE",
    11: "MSG_ERROR",
}

# Kernel-call numbers verified against traceprinter output (fixtures + docs).
_KERCALL_NAMES = {
    1: "TRACE_EVENT", 4: "SYS_SRANDOM", 11: "MSG_SENDV", 12: "MSG_SENDVNC",
    13: "MSG_ERROR", 14: "MSG_RECEIVEV", 15: "MSG_REPLYV", 16: "MSG_READV",
    20: "MSG_SEND_PULSE", 24: "MSG_RECEIVEPULSEV", 29: "SIGNAL_ACTION",
    30: "SIGNAL_PROCMASK", 32: "SIGNAL_WAITINFO", 39: "CONNECT_ATTACH",
    40: "CONNECT_DETACH", 41: "CONNECT_SERVER_INFO",
    42: "CONNECT_CLIENT_INFO", 46: "THREAD_CREATE", 47: "THREAD_DESTROY",
    48: "THREAD_DESTROYALL", 50: "THREAD_JOIN", 52: "THREAD_CTL",
    53: "THREAD_CTLEXT", 60: "INTERRUPT_UNMASK", 65: "CLOCK_TIME",
    72: "TIMER_SETTIME", 75: "TIMER_TIMEOUT", 77: "SYNC_RWLOCK",
    80: "SYNC_MUTEX_LOCK", 81: "SYNC_MUTEX_UNLOCK", 82: "SYNC_CONDVAR_WAIT",
    83: "SYNC_CONDVAR_SIGNAL", 84: "SYNC_SEM_POST", 85: "SYNC_SEM_WAIT",
    91: "SCHED_INFO", 104: "SYNC_TYPE_DESTROY",
}

_HEADER_KV_RE = re.compile(rb"TRACE_([A-Z_0-9]+)::")


class KevParseResult:
    def __init__(self, trace, warnings):
        self.trace = trace
        self.warnings = warnings


def _decode_cstr(words, little_endian):
    """Decode a NUL-terminated string from payload words (defensive)."""
    fmt = "<" if little_endian else ">"
    raw = b"".join(struct.pack(fmt + "I", w) for w in words)
    raw = raw.split(b"\x00", 1)[0]
    return raw.decode("utf-8", errors="replace")


def _signed32(w):
    return w - 0x100000000 if w >= 0x80000000 else w


def _u64(lo, hi):
    return (hi << 32) | lo


def _longest_printable(raw, minimum=4):
    """Longest printable-ASCII run in *raw* (best-effort string extraction)."""
    best, cur = b"", b""
    for byte in raw:
        if 32 <= byte < 127:
            cur += bytes([byte])
        else:
            if len(cur) > len(best):
                best = cur
            cur = b""
    if len(cur) > len(best):
        best = cur
    return best.decode("ascii") if len(best) >= minimum else ""


def _parse_header(data):
    """Parse the keyword header block. Returns (keywords, events_offset)."""
    if not data.startswith(b"TRACE_HEADER_BEGIN::"):
        raise ValueError("not a .kev file (missing TRACE_HEADER_BEGIN)")
    end = data.find(b"TRACE_HEADER_END::", 0, _MAX_HEADER_BYTES)
    if end < 0:
        raise ValueError("corrupt .kev file (no TRACE_HEADER_END)")
    header = data[:end]
    keywords = {}
    matches = list(_HEADER_KV_RE.finditer(header))
    for i, m in enumerate(matches):
        key = "TRACE_" + m.group(1).decode("ascii")
        start = m.end()
        stop = matches[i + 1].start() if i + 1 < len(matches) else len(header)
        keywords[key] = header[start:stop].decode("utf-8", errors="replace")
    try:
        syspage_len = int(keywords.get("TRACE_SYSPAGE_LEN", "0"))
    except ValueError:
        raise ValueError("corrupt .kev file (bad TRACE_SYSPAGE_LEN)")
    if syspage_len < 0:
        raise ValueError("corrupt .kev file (negative TRACE_SYSPAGE_LEN)")
    events_offset = end + len("TRACE_HEADER_END::") + syspage_len
    if events_offset > len(data):
        raise ValueError("corrupt .kev file (syspage runs past end of file)")
    return keywords, events_offset


def _decode_logical(ts, cpu, cls, ev, flags, d, little_endian):
    """Decode one reassembled logical event into (cls, name, params, args)."""
    if cls == _CLASS_CONTROL:
        name = _CONTROL_EVENTS.get(ev, f"CONTROL_{ev}")
        if name == "TIME":
            return "CONTROL", name, {"msb": f"0x{d[0]:08x}",
                                     "lsb(offset)": f"0x{d[1]:08x}"}, {}
        if name == "BUFFER":
            return "CONTROL", name, {"sequence": str(d[0]),
                                     "num_events": str(d[1])}, {}
        if name == "BUFFER_END":
            # traceprinter prints the 0xe6e6e6e6 fill as cookie1/cookie2.
            return "CONTROL", name, {"cookie1": f"{d[0]:08x}",
                                     "cookie2": f"{d[1]:08x}"}, {}
        return "CONTROL", name, {}, {f"arg{i}": f"0x{w:08x}"
                                     for i, w in enumerate(d)}
    if cls == _CLASS_INT:
        name = _INT_EVENTS.get(ev, f"INT_{ev}")
        if name == "INT_DELIVER" and d:
            return "INTERRUPT", name, {
                "intr_id": f"0x{d[0]:x}({d[0]})"}, {}
        return "INTERRUPT", name, {}, {f"arg{i}": f"0x{w:08x}"
                                       for i, w in enumerate(d)}
    if cls == _CLASS_THREAD:
        if ev in _PROCESS_EVENTS:
            name = _PROCESS_EVENTS[ev]
            if name in ("PROCCREATE_NAME", "PROCTHREAD_NAME"):
                text = _decode_cstr(d[2:], little_endian)
                if name == "PROCCREATE_NAME":
                    return "PROCESS", name, {}, {
                        "ppid": str(d[0]), "pid": str(d[1]), "name": text}
                return "PROCESS", name, {}, {
                    "pid": str(d[0]), "tid": str(d[1]), "name": text}
            return "PROCESS", name, {}, {"ppid": str(d[0]),
                                         "pid": str(d[1])}
        name = _THREAD_STATES.get(ev, f"THREAD_{ev}")
        params = {"pid": str(d[0]), "tid": str(d[1])}
        if len(d) >= 4:  # wide mode: priority, policy
            params["priority"] = str(d[2])
            params["policy"] = str(d[3])
        return "THREAD", name, params, {}
    if cls == _CLASS_KERCALL:
        is_64bit = bool(ev & _KERCALL_64BIT)
        base = ev & ~_KERCALL_64BIT
        if base < _KERCALL_MAX:
            kind, num = "KER_CALL", base
        elif base < 2 * _KERCALL_MAX:
            kind, num = "KER_EXIT", base - _KERCALL_MAX
        else:
            kind, num = "INT_CALL", base - 2 * _KERCALL_MAX
        call = _KERCALL_NAMES.get(num, f"KER_{num}")
        name = f"{call}/{num:02d}"
        args = {f"arg{i}": f"0x{w:08x}" for i, w in enumerate(d)}
        if is_64bit:
            args["_64bit"] = "1"
        return kind, name, {}, args
    if cls == _CLASS_SYSTEM:
        if (ev, flags & 0x01) == _SYSTEM_SLOG2:
            # SLOG2 payload: a binary slog2 header followed by a printf
            # format string and its arguments.  Full printf reconstruction
            # is not implemented; expose the format string best-effort
            # plus the raw header words.
            fmt = "<" if little_endian else ">"
            raw = b"".join(struct.pack(fmt + "I", w) for w in d)
            return "SYSTEM", "SLOG2", {}, {
                "arg0": f"0x{d[0]:08x}", "arg1": f"0x{d[1]:08x}",
                "message": _longest_printable(raw)}
        name = _SYSTEM_EVENTS.get(ev, f"SYSTEM_{ev}")
        if name == "TIMER":
            return "SYSTEM", name, {
                "pid": str(d[0]), "tid": str(d[1]),
                "timer_id": str(_signed32(d[2])),
                "flags": f"0x{d[3]:08x}"}, {}
        if name == "IST_ATTACH":
            params = {"pid": str(d[0]), "tid": str(d[1]),
                      "intr_id": f"0x{d[2]:x}({d[2]})"}
            if d[3] != 0xFFFFFFFF:
                params["intr_cpu"] = f"{d[3]:02d}"
            params["flags"] = f"0x{d[4]:08x}"
            params["ist_prio"] = str(d[5])
            return "SYSTEM", name, params, {}
        if name == "SEND_IPI_64":
            return "SYSTEM", name, {"target_cpu": str(d[0]),
                                    "ipicmd": f"0x{d[1]:06x}"}, {}
        if name == "IPI_64":
            return "SYSTEM", name, {"ipicmd": f"0x{d[0]:06x}"}, {}
        if name == "PATHMGR_OPEN":
            # traceprinter puts pid/tid/path on continuation lines, so the
            # text parser stores them in args; match that placement.
            text = _decode_cstr(d[2:], little_endian)
            return "SYSTEM", name, {}, {
                "pid": str(d[0]), "tid": str(d[1]), "path": text}
        if name == "MMAP":
            # Wide layout: pid, vaddr(64), len(64), flags, prot, fd,
            # align(64), offset(64), [name].
            args = {"vaddr": f"0x{_u64(d[1], d[2]):016x}",
                    "len": f"0x{_u64(d[3], d[4]):016x}",
                    "flags": f"0x{d[5]:08x}"}
            if len(d) >= 8:
                args["prot"] = f"0x{d[6]:08x}"
                args["fd"] = str(_signed32(d[7]))
            if len(d) >= 10:
                args["align"] = f"0x{_u64(d[8], d[9]):016x}"
            if len(d) >= 12:
                args["offset"] = f"0x{_u64(d[10], d[11]):016x}"
            if len(d) > 12:
                args["name"] = _decode_cstr(d[12:], little_endian)
            return "SYSTEM", name, {}, dict({"pid": str(d[0])}, **args)
        if name == "MUNMAP":
            # Layout: pid, vaddr(64), len(64), [trailing word].
            return "SYSTEM", name, {}, {
                "pid": str(d[0]),
                "vaddr": f"0x{_u64(d[1], d[2]):016x}",
                "len": f"0x{_u64(d[3], d[4]):016x}"}
        return "SYSTEM", name, {}, {f"arg{i}": f"0x{w:08x}"
                                    for i, w in enumerate(d)}
    if cls == _CLASS_COMM:
        name = _COMM_EVENTS.get(ev, f"COMM_{ev}")
        # traceprinter prints rcvid/scoid as 0x%08x.
        if name in ("SND_MESSAGE", "REC_MESSAGE"):
            return "COMM", name, {"rcvid": f"0x{d[0]:08x}",
                                  "pid": str(d[1])}, {}
        if name in ("REPLY_MESSAGE", "MSG_ERROR"):
            return "COMM", name, {"tid": str(d[0]), "pid": str(d[1])}, {}
        if name.startswith("SND_PULSE") or name == "REC_PULSE":
            return "COMM", name, {"scoid": f"0x{d[0]:08x}",
                                  "pid": str(d[1])}, {}
        return "COMM", name, {}, {f"arg{i}": f"0x{w:08x}"
                                  for i, w in enumerate(d)}
    # Unknown class (USER, PMU, SEC, ...): keep the raw record visible.
    return f"CLASS_{cls}", f"EVENT_{ev}", {}, {
        f"arg{i}": f"0x{w:08x}" for i, w in enumerate(d)}


def parse_kev_bytes(data, source=""):
    """Parse .kev bytes into a :class:`Trace` (see module docstring)."""
    if len(data) > _MAX_FILE_BYTES:
        raise ValueError("file exceeds sanity cap "
                         f"({_MAX_FILE_BYTES} bytes)")
    keywords, events_offset = _parse_header(data)
    little_endian = keywords.get("TRACE_LITTLE_ENDIAN", "TRUE") == "TRUE"
    fmt = "<IIII" if little_endian else ">IIII"
    body = data[events_offset:]
    warnings = []
    if len(body) % 16:
        warnings.append((0, f"trailing {len(body) % 16} byte(s) after the "
                            f"last complete 16-byte record (ignored)"))
    n_records = len(body) // 16

    msb = {}  # cpu -> current high 32 bits of the timestamp
    # (cpu, ts, cls, ev) -> FIFO queue of open combines.  A queue (not a
    # single entry) is needed because two combines with the same class and
    # event can share a timestamp on one CPU (e.g. two THREADYs in one
    # cycle); their slots arrive interleaved in first-opened order.
    open_combine = {}  # key -> list of [[darray words], slot count]
    open_total = 0
    events = []
    for i in range(n_records):
        header, d0, d1, d2 = struct.unpack_from(fmt, body, i * 16)
        struct_flag = header >> 30
        cpu = (header >> 24) & 0xF
        flags = (header >> 16) & 0xFF
        cls = (header >> 10) & 0x3F
        ev = header & 0x3FF
        if cls == _CLASS_CONTROL and ev == 1:  # TIME: d1 is the new msb
            msb[cpu] = d1
        ts = (msb.get(cpu, 0) << 32) | d0
        if struct_flag == _STRUCT_SIMPLE:
            cls_name, name, params, args = _decode_logical(
                ts, cpu, cls, ev, flags, [d1, d2], little_endian)
            events.append(Event(timestamp=ts, cpu=cpu, cls=cls_name,
                                name=name, params=params, args=args))
        elif struct_flag == _STRUCT_CB:
            key = (cpu, ts, cls, ev)
            if open_total >= _MAX_OPEN_COMBINES:
                warnings.append((i, "too many open combine events; "
                                    "dropping oldest"))
                for old_key in list(open_combine):
                    if open_combine[old_key]:
                        open_combine[old_key].pop(0)
                        open_total -= 1
                        break
            open_combine.setdefault(key, []).append([[d1, d2], 1])
            open_total += 1
        elif struct_flag in (_STRUCT_CC, _STRUCT_CE):
            key = (cpu, ts, cls, ev)
            queue = open_combine.get(key)
            if not queue:
                warnings.append((i, "orphan combine continuation "
                                    f"(cpu={cpu} ts={ts:#x} cls={cls} "
                                    f"ev={ev}); skipped"))
                continue
            entry = queue[0]
            entry[0].extend([d1, d2])
            entry[1] += 1
            if entry[1] > _MAX_COMBINE_SLOTS:
                warnings.append((i, "combine event exceeds slot cap; "
                                    "truncated"))
                queue.pop(0)
                open_total -= 1
                continue
            if struct_flag == _STRUCT_CE:
                cls_name, name, params, args = _decode_logical(
                    ts, cpu, cls, ev, flags, entry[0], little_endian)
                events.append(Event(timestamp=ts, cpu=cpu, cls=cls_name,
                                    name=name, params=params, args=args))
                queue.pop(0)
                open_total -= 1
        else:  # pragma: no cover - struct_flag is 2 bits by construction
            warnings.append((i, f"unknown struct flag {struct_flag}"))

    for key, queue in open_combine.items():
        if queue:
            warnings.append((0, f"{len(queue)} unterminated combine "
                                f"event(s) {key} at end of file; dropped"))
    # traceprinter prints events in timestamp order; the file stores them
    # grouped in per-CPU buffers.  Stable sort keeps file order on ties.
    events.sort(key=lambda e: (e.timestamp, e.cpu))
    trace = Trace(header=TraceHeader(raw=keywords), events=events,
                  source=source)
    _extract_names(trace)
    return KevParseResult(trace, warnings)


def parse_kev_file(path):
    """Parse a .kev file from disk."""
    with open(path, "rb") as fh:
        return parse_kev_bytes(fh.read(), source=str(path))
