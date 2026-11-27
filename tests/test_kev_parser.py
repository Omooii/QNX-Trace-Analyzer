"""Unit tests for the binary .kev parser (synthetic .kev files).

Builds minimal .kev files in-memory from the documented/reverse-engineered
layout (see docs/kev-format.md) and checks decoding, combine reassembly,
timestamp reconstruction and defensive behaviour on malformed input.
"""

import struct
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from qnx_trace.kev_parser import parse_kev_bytes

S, CB, CC, CE = 0, 1, 2, 3


def _header(struct_flag, cpu, cls, ev, flags=0):
    return ((struct_flag & 3) << 30) | ((cpu & 0xF) << 24) | \
        ((flags & 0xFF) << 16) | ((cls & 0x3F) << 10) | (ev & 0x3FF)


def _rec(struct_flag, cpu, cls, ev, d0, d1=0, d2=0, flags=0):
    return struct.pack("<IIII", _header(struct_flag, cpu, cls, ev, flags),
                       d0, d1, d2)


def _kev(records, syspage_len=0, cycles_per_sec=1_000_000):
    header = (
        b"TRACE_HEADER_BEGIN::"
        b"TRACE_DATE::Mon Nov 23 00:00:00 2026"
        b"TRACE_LITTLE_ENDIAN::TRUE"
        b"TRACE_CYCLES_PER_SEC::" + str(cycles_per_sec).encode() +
        b"TRACE_CPU_NUM::2"
        b"TRACE_SYSPAGE_LEN::" + str(syspage_len).encode() +
        b"TRACE_HEADER_END::"
    )
    return header + b"\x00" * syspage_len + b"".join(records)


def test_simple_thread_event_and_timestamp_msb():
    # TIME sets msb=1, then a THRUNNING at low word 0x100 -> ts 0x100000100.
    data = _kev([
        _rec(S, 0, 1, 1, 0x0, d1=1, d2=0),          # CONTROL TIME msb=1
        _rec(S, 0, 4, 1, 0x100, d1=1234, d2=2),    # THREAD THRUNNING
    ])
    r = parse_kev_bytes(data)
    assert not r.warnings
    assert len(r.trace.events) == 2
    assert r.trace.events[1].timestamp == 0x100000100
    assert r.trace.events[1].name == "THRUNNING"
    assert r.trace.events[1].thread == (1234, 2)


def test_wide_thread_combine():
    # THREADY as a 2-slot combine: CB (pid, tid), CE (priority, policy).
    data = _kev([
        _rec(CB, 0, 4, 2, 0x100, d1=100, d2=3),
        _rec(CE, 0, 4, 2, 0x100, d1=50, d2=2),
    ])
    r = parse_kev_bytes(data)
    assert len(r.trace.events) == 1
    ev = r.trace.events[0]
    assert ev.name == "THREADY"
    assert ev.thread == (100, 3)
    assert ev.priority == 50
    assert ev.params["policy"] == "2"


def test_interleaved_combines():
    # Two combines with the same timestamp on one CPU, slots interleaved.
    data = _kev([
        _rec(CB, 0, 4, 2, 0x100, d1=100, d2=3),   # THREADY A
        _rec(CB, 0, 4, 2, 0x100, d1=200, d2=4),   # THREADY B
        _rec(CE, 0, 4, 2, 0x100, d1=50, d2=2),    # A ends (FIFO)
        _rec(CE, 0, 4, 2, 0x100, d1=10, d2=2),    # B ends
    ])
    r = parse_kev_bytes(data)
    assert len(r.trace.events) == 2
    assert r.trace.events[0].thread == (100, 3)
    assert r.trace.events[0].priority == 50
    assert r.trace.events[1].thread == (200, 4)
    assert r.trace.events[1].priority == 10


def test_proccreate_name_string_payload():
    name = b"demo\x00"  # 5 bytes, padded to one 8-byte slot
    words = struct.unpack("<2I", name + b"\x00" * (8 - len(name)))
    data = _kev([
        _rec(CB, 0, 4, 192, 0x100, d1=0, d2=1234),
        _rec(CE, 0, 4, 192, 0x100, d1=words[0], d2=words[1]),
    ])
    r = parse_kev_bytes(data)
    ev = r.trace.events[0]
    assert ev.cls == "PROCESS" and ev.name == "PROCCREATE_NAME"
    assert ev.args["name"] == "demo"
    assert r.trace.process_names[1234] == "demo"


def test_kercall_exit_and_64bit_flag():
    data = _kev([
        _rec(S, 0, 2, 11, 0x100),     # MSG_SENDV enter
        _rec(S, 0, 2, 139, 0x200),    # MSG_SENDV exit (11+128)
        _rec(S, 0, 2, 651, 0x300),    # MSG_SENDV exit, 64-bit (11+128+512)
    ])
    r = parse_kev_bytes(data)
    names = [(e.cls, e.name) for e in r.trace.events]
    assert names == [("KER_CALL", "MSG_SENDV/11"),
                     ("KER_EXIT", "MSG_SENDV/11"),
                     ("KER_EXIT", "MSG_SENDV/11")]
    assert r.trace.events[2].args["_64bit"] == "1"


def test_system_events():
    data = _kev([
        _rec(CB, 0, 5, 29, 0x100, d1=1, d2=5),     # IST_ATTACH CB
        _rec(CC, 0, 5, 29, 0x100, d1=0x80010000, d2=0),
        _rec(CE, 0, 5, 29, 0x100, d1=0xA8, d2=254),
        _rec(S, 0, 5, 544, 0x200, d1=1, d2=1),     # SEND_IPI_64
    ])
    r = parse_kev_bytes(data)
    ist = r.trace.events[0]
    assert ist.name == "IST_ATTACH"
    assert ist.params["intr_id"] == "0x80010000(2147549184)"
    assert ist.params["intr_cpu"] == "00"
    assert ist.params["ist_prio"] == "254"
    assert r.trace.events[1].name == "SEND_IPI_64"
    assert r.trace.events[1].params["target_cpu"] == "1"


def test_not_a_kev_file():
    with pytest.raises(ValueError, match="not a .kev file"):
        parse_kev_bytes(b"hello world, not a trace")


def test_truncated_header():
    with pytest.raises(ValueError, match="no TRACE_HEADER_END"):
        parse_kev_bytes(b"TRACE_HEADER_BEGIN::TRACE_DATE::x")


def test_syspage_past_end_of_file():
    # Header claims a 1 GiB syspage but the file is tiny: must raise,
    # not allocate.
    header = (b"TRACE_HEADER_BEGIN::"
              b"TRACE_SYSPAGE_LEN::1073741824"
              b"TRACE_HEADER_END::")
    with pytest.raises(ValueError, match="syspage runs past end"):
        parse_kev_bytes(header)


def test_trailing_partial_record_warns():
    data = _kev([_rec(S, 0, 4, 1, 0x100, d1=1, d2=2)]) + b"\x00" * 7
    r = parse_kev_bytes(data)
    assert len(r.trace.events) == 1
    assert any("trailing" in w[1] for w in r.warnings)


def test_orphan_continuation_warns_and_skips():
    data = _kev([_rec(CE, 0, 4, 2, 0x100, d1=50, d2=2)])
    r = parse_kev_bytes(data)
    assert len(r.trace.events) == 0
    assert any("orphan" in w[1] for w in r.warnings)


def test_unterminated_combine_dropped_with_warning():
    data = _kev([_rec(CB, 0, 4, 2, 0x100, d1=100, d2=3)])
    r = parse_kev_bytes(data)
    assert len(r.trace.events) == 0
    assert any("unterminated" in w[1] for w in r.warnings)


def test_unknown_class_kept_visible():
    data = _kev([_rec(S, 0, 6, 3, 0x100, d1=7, d2=8)])
    r = parse_kev_bytes(data)
    ev = r.trace.events[0]
    assert ev.cls == "CLASS_6" and ev.name == "EVENT_3"
    assert ev.args["arg0"] == "0x00000007"
