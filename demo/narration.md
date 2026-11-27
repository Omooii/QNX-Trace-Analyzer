# Narration — QNX Trace Analyzer demo video (English)
# 8 scenes. TTS: /opt/hatch/bin/tts speak --text-stdin --speed 125

## SCENE 0 — Title
QNX Trace Analyzer. A host tool that turns QNX kernel traces into answers: which thread waited, how long, and what the CPU was doing instead.

## SCENE 1 — The problem
When a real-time thread misses its deadline, the first question is always: what was the CPU doing instead? QNX ships tracelogger and traceprinter, but reading thousands of raw events by hand is slow — and the binary dot-kev format is only partly documented.

## SCENE 2 — Install and tests
Install takes a minute: Python 3.10 or newer, no other dependencies. Clone the repo, create a virtual environment, install, and check the version. The test suite has 45 tests — and they all pass.

## SCENE 3 — Validate a real .kev file
First, validate a real capture. The first buffer of a real QNX 8.0 trace has 423 events in about 200 milliseconds. The parser reads every 16-byte record and reports zero warnings. The file is treated as untrusted input, so all lengths and strings are bounds-checked.

## SCENE 4 — Analyse a trace with a known answer
Next, a trace with a known answer. High-priority R-T task becomes ready at 2000 microseconds, but runs only at 2800 — an 800 microsecond priority inversion, because a low-priority holder ran on that CPU the whole time. Its first job misses its 500 microsecond deadline; the second meets it. The tool recovers the planted story: the 800 microsecond inversion, one miss in two jobs, worst response 1.20 milliseconds.

## SCENE 5 — The HTML report
The HTML report is a single self-contained file — no CDN, no JavaScript dependencies. It shows the findings, a per-CPU timeline with inversion windows highlighted, CPU utilisation, and the latency, inversion, deadline and thread tables.

## SCENE 6 — The same analysis on the real capture
The same analysis runs on the real capture: 423 events, 200 milliseconds, 11 threads, zero inversions in this first buffer — and a worst latency of 19.39 milliseconds.

## SCENE 7 — Validation and honest scope
Validation: the binary parser was checked against 8 real QNX 8.0 traces — 106,298 events — and agrees with the text parser on every event. One honest limit: no live QNX validation was performed, because the tool was built without a local SDP.
