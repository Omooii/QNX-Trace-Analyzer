"""QNX Trace Analyzer — parse QNX kernel traces and report real-time behaviour.

Inputs: binary ``.kev`` files (from ``tracelogger``) and ``traceprinter`` text
output. Analyses: scheduling latency, priority inversion, ISR/DPC time,
deadline misses, CPU utilisation — with an HTML timeline report.
"""

__version__ = "0.1.0"
