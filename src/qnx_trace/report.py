"""Self-contained HTML report generator (single file, no CDN, no JS deps).

Renders the analysis as one HTML document: findings, summary tables and a
per-CPU timeline (SVG) of thread run segments, with priority-inversion
windows highlighted.  Everything is inline so the report can be opened
from disk or attached to a Devpost submission without a server.
"""

from __future__ import annotations

import html
import json

from .analysis import _fmt_us, _us
from .events import BLOCKED_STATES

_MAX_SEGMENTS = 20000
_LANE_HEIGHT = 26
_LANE_GAP = 8
_TIME_AXIS_HEIGHT = 22


def _thread_color(key, name):
    """Stable, readable colour per thread (hash -> HSL)."""
    if name and name.startswith("idle_cpu"):
        return "#c9c9c9"
    h = (abs(hash(key)) % 360)
    return f"hsl({h}, 55%, 62%)"


def _escape(text):
    return html.escape(str(text), quote=True)


def _timeline_svg(analysis, width=1100):
    """Per-CPU run timeline as an SVG string (or '' if no runs)."""
    tr = analysis.trace
    if not analysis.cpu_runs or not tr.duration_cycles:
        return ""
    cpus = sorted(analysis.cpu_runs)
    t0 = tr.start_time
    span = tr.duration_cycles
    lanes = len(cpus)
    height = _TIME_AXIS_HEIGHT + lanes * (_LANE_HEIGHT + _LANE_GAP)
    parts = [f'<svg class="timeline" viewBox="0 0 {width} {height}" '
             f'role="img" aria-label="Per-CPU run timeline">']
    # Time axis ticks (10 divisions).
    for i in range(11):
        x = 70 + (width - 80) * i / 10
        us = _us(tr, span * i / 10)
        parts.append(f'<line x1="{x:.1f}" y1="4" x2="{x:.1f}" y2="{height}" '
                     f'class="grid"/>')
        parts.append(f'<text x="{x:.1f}" y="14" class="axis" '
                     f'text-anchor="middle">{_fmt_us(us)}</text>')
    # Inversion windows (red bands, behind the lanes).
    for inv in analysis.inversions:
        if inv["inversion_us"] is None:
            continue
        cpu = inv["cpu"]
        if cpu not in cpus:
            continue
        lane = cpus.index(cpu)
        y = _TIME_AXIS_HEIGHT + lane * (_LANE_HEIGHT + _LANE_GAP)
        x1 = 70 + (width - 80) * (inv["start"] - t0) / span
        x2 = 70 + (width - 80) * (inv["end"] - t0) / span
        parts.append(f'<rect x="{x1:.1f}" y="{y}" width="{max(1.0, x2 - x1):.1f}" '
                     f'height="{_LANE_HEIGHT}" class="inversion">'
                     f'<title>Priority inversion: '
                     f'{_escape(tr.thread_label(*inv["thread"]))} waited '
                     f'{_fmt_us(inv["duration_us"])}, '
                     f'{_fmt_us(inv["inversion_us"])} inverted</title></rect>')
    # Run segments.
    total_segments = sum(len(r) for r in analysis.cpu_runs.values())
    stride = max(1, total_segments // _MAX_SEGMENTS)
    for lane, cpu in enumerate(cpus):
        y = _TIME_AXIS_HEIGHT + lane * (_LANE_HEIGHT + _LANE_GAP)
        parts.append(f'<text x="4" y="{y + 17}" class="lane-label">'
                     f'CPU {cpu}</text>')
        parts.append(f'<rect x="70" y="{y}" width="{width - 80}" '
                     f'height="{_LANE_HEIGHT}" class="lane-bg"/>')
        for idx, (s, e, thread, state, _prio) in enumerate(
                analysis.cpu_runs[cpu]):
            if idx % stride:
                continue
            x = 70 + (width - 80) * (s - t0) / span
            w = max(1.0, (width - 80) * (e - s) / span)
            label = tr.thread_label(*thread) if thread else "?"
            color = (_thread_color(thread, label) if state == "THRUNNING"
                     else "#e67e22")
            title = (f"{_escape(label)} ({state}) "
                     f"{_fmt_us(_us(tr, e - s))}")
            parts.append(f'<rect x="{x:.1f}" y="{y + 2}" '
                         f'width="{w:.1f}" height="{_LANE_HEIGHT - 4}" '
                         f'fill="{color}"><title>{title}</title></rect>')
    parts.append("</svg>")
    if stride > 1:
        parts.append(f'<p class="note">Timeline decimated {stride}:1 '
                     f'({total_segments} run segments).</p>')
    return "\n".join(parts)


def _findings_html(analysis):
    if not analysis.findings:
        return "<p>No findings.</p>"
    items = []
    for f in analysis.findings:
        sev = f.get("severity", "info")
        items.append(f'<div class="finding {sev}">'
                     f'<span class="sev">{sev.upper()}</span> '
                     f'{_escape(f.get("text", ""))}</div>')
    return "\n".join(items)


def _cpu_table(analysis):
    rows = []
    for cpu in sorted(analysis.cpu_runs):
        total = analysis.cpu_total.get(cpu, 0)
        idle = analysis.cpu_idle.get(cpu, 0)
        intr = analysis.intr_time_by_cpu.get(cpu, 0)
        util = (100.0 * (total - idle) / total) if total else None
        util_cell = f"{util:.1f}%" if util is not None else "?"
        rows.append(
            f"<tr><td>CPU {cpu}</td>"
            f"<td>{_fmt_us(_us(analysis.trace, total))}</td>"
            f"<td>{util_cell}</td>"
            f"<td>{_fmt_us(_us(analysis.trace, idle))}</td>"
            f"<td>{_fmt_us(_us(analysis.trace, intr))}</td></tr>")
    return ("<table><thead><tr><th>CPU</th><th>Observed</th>"
            "<th>Utilisation</th><th>Idle</th><th>Interrupt time</th>"
            "</tr></thead><tbody>" + "".join(rows) + "</tbody></table>")


def _latency_table(analysis, limit=15):
    tr = analysis.trace
    rows = []
    scored = []
    for key, info in analysis.threads.items():
        if info.is_kernel_pseudo_thread(tr):
            continue
        waits = [d for (_s, _e, d, _p, _c) in info.ready_waits]
        if waits:
            scored.append((max(waits), key, info, len(waits),
                           sum(waits) / len(waits)))
    scored.sort(reverse=True)
    for worst, key, info, n, mean in scored[:limit]:
        rows.append(
            f"<tr><td>{_escape(tr.thread_label(*key))}</td>"
            f"<td>{info.priority}</td><td>{n}</td>"
            f"<td>{_fmt_us(_us(tr, worst))}</td>"
            f"<td>{_fmt_us(_us(tr, mean))}</td></tr>")
    if not rows:
        return "<p>No ready waits recorded.</p>"
    return ("<table><thead><tr><th>Thread</th><th>Priority</th>"
            "<th>Waits</th><th>Worst latency</th><th>Mean latency</th>"
            "</tr></thead><tbody>" + "".join(rows) + "</tbody></table>")


def _inversion_table(analysis, limit=15):
    tr = analysis.trace
    invs = sorted(analysis.inversions,
                  key=lambda i: i["inversion_us"] or 0, reverse=True)
    rows = []
    for inv in invs[:limit]:
        rows.append(
            f"<tr><td>{_escape(tr.thread_label(*inv['thread']))}</td>"
            f"<td>{inv['priority']}</td><td>CPU {inv['cpu']}</td>"
            f"<td>{_fmt_us(inv['duration_us'])}</td>"
            f"<td>{_fmt_us(inv['inversion_us'])}</td>"
            f"<td>{_escape(tr.thread_label(*inv['worst_blocker']))}</td></tr>")
    if not rows:
        return "<p>No priority inversions detected.</p>"
    return ("<table><thead><tr><th>Waiting thread</th><th>Priority</th>"
            "<th>CPU</th><th>Wait</th><th>Inverted time</th>"
            "<th>Worst blocker</th></tr></thead><tbody>"
            + "".join(rows) + "</tbody></table>")


def _thread_table(analysis):
    tr = analysis.trace
    rows = []
    for key, info in sorted(analysis.threads.items(),
                            key=lambda kv: -kv[1].run_time):
        blocked = {}
        for (s, e, st, _cpu) in info.state_intervals:
            if st in BLOCKED_STATES:
                blocked[st] = blocked.get(st, 0) + (e - s)
        blocked_str = ", ".join(
            f"{st} {_fmt_us(_us(tr, v))}" for st, v in
            sorted(blocked.items(), key=lambda kv: -kv[1])[:3])
        rows.append(
            f"<tr><td>{_escape(tr.thread_label(*key))}</td>"
            f"<td>{info.priority}</td>"
            f"<td>{_fmt_us(_us(tr, info.run_time))}</td>"
            f"<td>{_fmt_us(_us(tr, info.intr_time))}</td>"
            f"<td>{len(info.activations)}</td>"
            f"<td>{_escape(blocked_str) if blocked_str else '&mdash;'}</td></tr>")
    return ("<table><thead><tr><th>Thread</th><th>Priority</th>"
            "<th>Run time</th><th>Interrupt time</th><th>Activations</th>"
            "<th>Top blocked states</th></tr></thead><tbody>"
            + "".join(rows) + "</tbody></table>")


def _deadline_table(analysis):
    if not analysis.deadline_results:
        return ("<p>No deadline configuration supplied "
                "(use <code>--deadlines</code>).</p>")
    tr = analysis.trace
    rows = []
    for key, res in analysis.deadline_results.items():
        rows.append(
            f"<tr><td>{_escape(tr.thread_label(*key))}</td>"
            f"<td>{res['spec'].get('deadline_us')} us</td>"
            f"<td>{res['jobs']}</td><td>{res['misses']}</td>"
            f"<td>{_fmt_us(res['worst_response_us'])}</td></tr>")
    return ("<table><thead><tr><th>Thread</th><th>Deadline</th>"
            "<th>Jobs</th><th>Misses</th><th>Worst response</th>"
            "</tr></thead><tbody>" + "".join(rows) + "</tbody></table>")


_CSS = """
body { font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
       margin: 2em auto; max-width: 1160px; padding: 0 1em; color: #222; }
h1 { font-size: 1.6em; } h2 { font-size: 1.2em; margin-top: 1.8em;
  border-bottom: 1px solid #ddd; padding-bottom: .2em; }
code { background: #f4f4f4; padding: 0 .3em; border-radius: 3px; }
table { border-collapse: collapse; width: 100%; margin: .5em 0; font-size: .92em; }
th, td { border: 1px solid #ddd; padding: .3em .6em; text-align: left; }
th { background: #f4f4f4; } tr:nth-child(even) td { background: #fafafa; }
.finding { border-left: 4px solid #888; padding: .4em .8em; margin: .4em 0;
  background: #fafafa; }
.finding .sev { font-weight: 700; font-size: .8em; margin-right: .4em; }
.finding.info { border-color: #2e86ab; }
.finding.warning { border-color: #e67e22; background: #fdf6ef; }
.finding.critical { border-color: #c0392b; background: #fdf0ef; }
.timeline { width: 100%; height: auto; display: block; }
.timeline .grid { stroke: #eee; stroke-width: 1; }
.timeline .axis { font-size: 10px; fill: #666; }
.timeline .lane-label { font-size: 11px; font-weight: 600; fill: #333; }
.timeline .lane-bg { fill: #f7f7f7; stroke: #e0e0e0; }
.timeline .inversion { fill: rgba(192, 57, 43, .25); stroke: #c0392b;
  stroke-width: .5; }
.note { font-size: .85em; color: #666; }
.meta { color: #555; font-size: .95em; }
footer { margin-top: 2em; color: #888; font-size: .85em; }
"""


def render_html(analysis, title=None):
    """Render the full HTML report for an :class:`Analysis`."""
    tr = analysis.trace
    title = title or f"QNX Trace Analyzer — {tr.source or 'trace'}"
    summary = analysis.to_dict()
    body = f"""
<h1>QNX Trace Analyzer report</h1>
<p class="meta">Source: <code>{_escape(tr.source or '?')}</code><br>
Events: {len(tr.events):,} &nbsp; Duration: {_fmt_us(_us(tr, tr.duration_cycles))}
&nbsp; CPUs: {tr.header.cpu_count or '?'} &nbsp;
Cycles/sec: {tr.cycles_per_sec or 'unknown'}</p>

<h2>Findings</h2>
{_findings_html(analysis)}

<h2>Timeline</h2>
<p class="note">Run segments per CPU (orange = interrupt context,
red bands = priority-inversion windows). Hover a segment for details.</p>
{_timeline_svg(analysis)}

<h2>CPU utilisation</h2>
{_cpu_table(analysis)}

<h2>Worst scheduling latency</h2>
{_latency_table(analysis)}

<h2>Priority inversions</h2>
{_inversion_table(analysis)}

<h2>Deadlines</h2>
{_deadline_table(analysis)}

<h2>Threads</h2>
{_thread_table(analysis)}

<details><summary>Raw JSON summary</summary>
<pre>{_escape(json.dumps(summary, indent=2, default=str))}</pre>
</details>

<footer>Generated by qnx-trace (QNX Trace Analyzer). Validation scope:
parsed and analysed from the input trace file only; no live QNX system
was involved. See README.md for the validation statement.</footer>
"""
    return ("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
            f"<title>{_escape(title)}</title>\n<style>{_CSS}</style>\n</head>\n"
            f"<body>\n{body}\n</body>\n</html>\n")


def write_html(analysis, path, title=None):
    """Render the report and write it to *path*."""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(render_html(analysis, title=title))
    return path
