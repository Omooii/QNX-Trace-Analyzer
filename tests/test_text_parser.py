"""Unit tests for the traceprinter text parser."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from qnx_trace.text_parser import parse_text

HEADER = """TRACEPRINTER version 8.0.0
TRACE_CYCLES_PER_SEC:: 2804090125
TRACE_CPU_NUM:: 2
 -- KERNEL EVENTS --
"""


def parse(text):
    return parse_text((HEADER + text).splitlines())


def test_basic_thread_event():
    r = parse("t:0x100 CPU:00 THREAD          :THRUNNING          "
              "pid:1 tid:3 priority:255 policy:8\n")
    assert not r.warnings
    ev = r.trace.events[0]
    assert (ev.timestamp, ev.cpu, ev.cls, ev.name) == (0x100, 0, "THREAD", "THRUNNING")
    assert ev.thread == (1, 3)
    assert ev.priority == 255
    assert ev.params["policy"] == "8"


def test_continuation_lines_and_multiline_payload():
    r = parse(
        "t:0x100 CPU:00 KER_CALL        :MSG_RECEIVEV/14\n"
        "                    chid:1\n"
        "t:0x200 CPU:00 COMM            :REC_MESSAGE\n"
        "                    rcvid:0x00080015 pid:123\n"
        "                    rmsg[0]:\"hello\n"
        "world\"\n")
    assert not r.warnings
    assert r.trace.events[0].args["chid"] == "1"
    assert r.trace.events[1].args["rmsg[0]"] == '"hello\nworld"'


def test_control_buffer_equals_form():
    r = parse("t:0x100 CPU:00 CONTROL         :BUFFER             "
              "sequence = 1, num_events = 1009\n")
    ev = r.trace.events[0]
    assert ev.params["sequence"] == "1"
    assert ev.params["num_events"] == "1009"


def test_kercall_exit_truncation_pairs_by_number():
    r = parse(
        "t:0x100 CPU:00 KER_CALL        :SYNC_CONDVAR_SIGNAL/83\n"
        "t:0x200 CPU:00 KER_EXIT         :SYNC_CONDVAR_SIG/83\n")
    assert r.trace.events[0].kernel_call_number == 83
    assert r.trace.events[1].kernel_call_number == 83


def test_usrevent_shape():
    r = parse("t:0x100 CPU:00 USREVENT:EVENT:12, d0:26 d1:1975\n")
    ev = r.trace.events[0]
    assert ev.cls == "USREVENT"
    assert ev.name == "EVENT:12"
    assert ev.params["d0"] == "26"


def test_slog2_kept_verbatim():
    r = parse("t:0x100 CPU:00 SYSTEM          :SLOG2              "
              "FA usbdi_client_connect(62)[tid:7]: pid 163853 proc=io-sock\n")
    ev = r.trace.events[0]
    assert ev.args["message"].startswith("FA usbdi_client_connect")
    assert "proc" not in ev.params  # not mangled into bogus keys


def test_comment_lines_tolerated():
    r = parse("# an annotated excerpt\n"
              "t:0x100 CPU:00 THREAD          :THRUNNING          pid:1 tid:3\n")
    assert not r.warnings
    assert len(r.trace.events) == 1


def test_process_and_thread_names_extracted():
    r = parse(
        "t:0x100 CPU:00 PROCESS         :PROCCREATE_NAME\n"
        "                    ppid:0\n"
        "                    pid:1234\n"
        "                    name:demo_app\n"
        "t:0x200 CPU:00 PROCESS         :PROCTHREAD_NAME\n"
        "                    pid:1234\n"
        "                    tid:2\n"
        "                    name:worker\n")
    assert r.trace.process_names[1234] == "demo_app"
    assert r.trace.thread_names[(1234, 2)] == "worker"
    assert r.trace.thread_label(1234, 2) == "worker (1234:2)"


def test_header_parsed():
    r = parse("t:0x100 CPU:00 THREAD          :THRUNNING          pid:1 tid:3\n")
    assert r.trace.cycles_per_sec == 2804090125
    assert r.trace.header.cpu_count == 2
