"""Deterministic executive report export serializers."""
import csv
import html
import io
import json


def serialize_report(payload, export_format):
    """Return (body, media_type, extension) for a bounded executive report."""
    if export_format == "json":
        return json.dumps(payload, ensure_ascii=False, indent=2, default=str), "application/json; charset=utf-8", "json"

    global_data = payload.get("global") or {}
    coverage = payload.get("coverage") or {}
    findings = payload.get("priority_findings") or []
    if export_format == "csv":
        stream = io.StringIO(newline="")
        writer = csv.writer(stream)
        writer.writerow(["record_type", "name", "score", "level", "events_or_mentions", "risk_signal_events"])
        writer.writerow(["global", "Global cyber risk index", global_data.get("score"), global_data.get("level"),
                         coverage.get("events_analyzed"), ""])
        for item in findings:
            writer.writerow([item.get("type"), item.get("name"), item.get("score"), item.get("level"),
                             item.get("events", item.get("mentions", "")), item.get("risk_signal_events", "")])
        return stream.getvalue(), "text/csv; charset=utf-8", "csv"

    if export_format == "html":
        esc = lambda value: html.escape(str(value if value is not None else "—"))
        rows = "".join(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
                esc(item.get("type")), esc(item.get("name")), esc(item.get("score")),
                esc(item.get("level")), esc(item.get("events", item.get("mentions", "—"))))
            for item in findings
        ) or '<tr><td colspan="5">No assessed priority findings available.</td></tr>'
        limitations = "".join(f"<li>{esc(item)}</li>" for item in payload.get("limitations", []))
        body = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>CyberPulse Strategic Cyber Risk Brief</title><style>
body{{font:15px/1.55 Arial,sans-serif;color:#172334;max-width:1000px;margin:40px auto;padding:0 24px}}
h1,h2{{color:#10243a}}.meta{{color:#5d6b7a}}.metrics{{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:24px 0}}
.metric{{border:1px solid #d8e0e8;border-radius:8px;padding:16px}}.metric b{{display:block;font-size:26px}}
table{{width:100%;border-collapse:collapse;margin:16px 0}}th,td{{text-align:left;padding:10px;border-bottom:1px solid #d8e0e8}}
th{{background:#f1f5f8}}.notice{{background:#f5f7f9;padding:14px;border-left:3px solid #73869b}}
@media print{{body{{margin:0;max-width:none}}}}</style></head><body>
<h1>CyberPulse · Strategic Cyber Risk Brief</h1><p class="meta">Generated: {esc(payload.get("generated_at"))} · Public-source intelligence</p>
<h2>Executive summary</h2><p>{esc(payload.get("executive_summary"))}</p>
<div class="metrics"><div class="metric">Global risk index<b>{esc(global_data.get("score"))}/100</b><span>{esc(global_data.get("level"))}</span></div>
<div class="metric">Evidence coverage<b>{esc(global_data.get("coverage"))}%</b></div>
<div class="metric">Events analyzed<b>{esc(coverage.get("events_analyzed"))}</b></div></div>
<h2>Priority findings</h2><table><thead><tr><th>Type</th><th>Entity</th><th>Index</th><th>Level</th><th>Events / mentions</th></tr></thead><tbody>{rows}</tbody></table>
<h2>Methodology and limitations</h2><p class="notice">Risk scores are evidence-weighted heuristic indices, not probabilities, loss forecasts or proof of compromise.</p><ul>{limitations}</ul>
<p class="meta">Country and organization references are public-text matches and do not establish victim status or attack origin.</p></body></html>"""
        return body, "text/html; charset=utf-8", "html"

    raise ValueError("Unsupported export format")
