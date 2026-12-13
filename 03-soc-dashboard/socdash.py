#!/usr/bin/env python3
"""socdash.py - turn security alerts into ONE self-contained HTML dashboard (no JavaScript, works offline).

Input: alert JSON from any detector, e.g. `detect.py --json` (detection rule engine) or a plain list:
    {"alerts": [{"rule_id","name","severity","time","group","mitre":[...],"evidence_count","sample"}]}

Safety: alert text frequently contains attacker-controlled data (usernames, URLs, log lines), so every value
is HTML-escaped, charts are generated server-side as inline SVG, and the page ships a Content-Security-Policy
that forbids scripts and all network requests. Opening a hostile alert file cannot execute code.
"""
import argparse
import html
import json
import os
import re
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone

SEV_ORDER = ["critical", "high", "medium", "low"]
SEV_RANK = {s: i for i, s in enumerate(SEV_ORDER)}
TECHNIQUES = {
    "T1003": ("OS Credential Dumping", "Credential Access"), "T1021": ("Remote Services", "Lateral Movement"),
    "T1046": ("Network Service Discovery", "Discovery"), "T1059": ("Command and Scripting Interpreter", "Execution"),
    "T1071": ("Application Layer Protocol", "Command and Control"), "T1078": ("Valid Accounts", "Initial Access"),
    "T1087": ("Account Discovery", "Discovery"), "T1098": ("Account Manipulation", "Persistence"),
    "T1110": ("Brute Force", "Credential Access"), "T1136": ("Create Account", "Persistence"),
    "T1190": ("Exploit Public-Facing Application", "Initial Access"), "T1204": ("User Execution", "Execution"),
    "T1486": ("Data Encrypted for Impact", "Impact"), "T1496": ("Resource Hijacking", "Impact"),
    "T1505": ("Server Software Component", "Persistence"), "T1548": ("Abuse Elevation Control Mechanism", "Privilege Escalation"),
    "T1552": ("Unsecured Credentials", "Credential Access"), "T1566": ("Phishing", "Initial Access"),
}
TECH_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")
MAX_TABLE_ROWS = 200
CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"


def esc(value):
    return html.escape(str(value), quote=True)


# ------------------------------------------------------------------ loading

def parse_time(value):
    if not value:
        return None
    text = str(value).strip().replace("Z", "+00:00")
    for parser in (datetime.fromisoformat, lambda t: datetime.strptime(t, "%Y-%m-%d %H:%M:%S")):
        try:
            dt = parser(text)
            if dt.tzinfo:
                dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
            return dt
        except (ValueError, TypeError):
            continue
    return None


def normalize(raw):
    """Return a clean alert dict, or None if it lacks the minimum fields."""
    if not isinstance(raw, dict):
        return None
    rule, name, sev = raw.get("rule_id"), raw.get("name"), str(raw.get("severity", "")).lower()
    if not rule or not name or sev not in SEV_RANK:
        return None
    mitre = raw.get("mitre") or []
    if isinstance(mitre, str):
        mitre = [mitre]
    try:
        evidence = int(raw.get("evidence_count", 1))
    except (TypeError, ValueError):
        evidence = 1
    return {"rule_id": str(rule), "name": str(name), "severity": sev, "time": parse_time(raw.get("time")),
            "time_text": str(raw.get("time") or ""), "group": str(raw.get("group") or "unknown"),
            "mitre": [str(m) for m in mitre if m], "evidence": max(1, evidence), "sample": str(raw.get("sample") or "")}


def load_alerts(paths):
    alerts, skipped = [], 0
    for path in paths:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        items = data.get("alerts", []) if isinstance(data, dict) else data
        if not isinstance(items, list):
            raise ValueError(f"{path}: expected a list of alerts or an object with an 'alerts' list")
        for raw in items:
            a = normalize(raw)
            if a:
                alerts.append(a)
            else:
                skipped += 1
    return alerts, skipped


# ---------------------------------------------------------------- analysis

def technique_info(tid):
    base = tid.split(".")[0]
    name, tactic = TECHNIQUES.get(base, ("Unmapped technique", "Unmapped"))
    return name, tactic


def bucketize(alerts):
    """Return (labels, counts, unit) for the timeline, choosing hourly/daily/weekly from the time span."""
    times = [a["time"] for a in alerts if a["time"]]
    if not times:
        return [], [], "none"
    lo, hi = min(times), max(times)
    span = hi - lo
    if span <= timedelta(hours=72):
        step, unit, fmt = timedelta(hours=1), "hour", "%m-%d %H:00"
        start = lo.replace(minute=0, second=0, microsecond=0)
    elif span <= timedelta(days=90):
        step, unit, fmt = timedelta(days=1), "day", "%Y-%m-%d"
        start = lo.replace(hour=0, minute=0, second=0, microsecond=0)
    else:
        step, unit, fmt = timedelta(days=7), "week", "%Y-%m-%d"
        start = lo.replace(hour=0, minute=0, second=0, microsecond=0)
    labels, counts, cur = [], [], start
    while cur <= hi:
        labels.append(cur.strftime(fmt))
        counts.append(sum(1 for t in times if cur <= t < cur + step))
        cur += step
    return labels, counts, unit


def summarize(alerts):
    by_sev = Counter(a["severity"] for a in alerts)
    by_group = Counter(a["group"] for a in alerts)
    by_tech, by_tactic = Counter(), Counter()
    for a in alerts:
        tactics = set()
        for t in a["mitre"]:
            by_tech[t] += 1
            tactics.add(technique_info(t)[1])
        for tac in tactics or {"Unmapped"}:
            by_tactic[tac] += 1
    times = [a["time"] for a in alerts if a["time"]]
    labels, counts, unit = bucketize(alerts)
    return {
        "total": len(alerts), "by_severity": {s: by_sev.get(s, 0) for s in SEV_ORDER},
        "top_sources": by_group.most_common(8), "techniques": by_tech.most_common(),
        "tactics": by_tactic.most_common(), "unique_sources": len(by_group),
        "first_seen": min(times).isoformat(sep=" ") if times else None,
        "last_seen": max(times).isoformat(sep=" ") if times else None,
        "timeline": {"unit": unit, "labels": labels, "counts": counts},
    }


# ------------------------------------------------------------------ charts

SEV_VAR = {"critical": "var(--crit)", "high": "var(--high)", "medium": "var(--med)", "low": "var(--low)"}


def hbar_chart(rows, title, colors=None, width=440):
    """rows: [(label, value)] -> accessible inline SVG horizontal bar chart."""
    if not rows:
        return f'<p class="muted">No data for {esc(title)}.</p>'
    row_h, label_w, pad = 28, 140, 8
    peak = max(v for _, v in rows) or 1
    height = row_h * len(rows) + pad * 2
    out = [f'<svg viewBox="0 0 {width} {height}" role="img" aria-label="{esc(title)}" class="chart"><title>{esc(title)}</title>']
    for i, (label, value) in enumerate(rows):
        y = pad + i * row_h
        bar_w = max(3, int((width - label_w - 44) * value / peak)) if value else 0
        color = (colors or {}).get(label, "var(--accent)")
        shown = label if len(label) <= 22 else label[:21] + "\u2026"
        out.append(f'<text x="{label_w - 8}" y="{y + 16}" text-anchor="end" class="lbl">{esc(shown)}</text>'
                   f'<rect x="{label_w}" y="{y + 3}" width="{bar_w}" height="{row_h - 8}" rx="3" fill="{color}"/>'
                   f'<text x="{label_w + bar_w + 6}" y="{y + 16}" class="val">{int(value)}</text>')
    out.append("</svg>")
    return "".join(out)


def column_chart(labels, counts, title, width=1000, height=230):
    if not counts or not any(counts):
        return f'<p class="muted">No timestamped alerts for {esc(title)}.</p>'
    left, bottom, top = 34, 38, 14
    peak = max(counts)
    n = len(counts)
    slot = (width - left - 10) / n
    bar_w = max(2, slot * 0.7)
    plot_h = height - bottom - top
    out = [f'<svg viewBox="0 0 {width} {height}" role="img" aria-label="{esc(title)}" class="chart"><title>{esc(title)}</title>',
           f'<line x1="{left}" y1="{top + plot_h}" x2="{width - 6}" y2="{top + plot_h}" class="axis"/>',
           f'<text x="{left - 6}" y="{top + 8}" text-anchor="end" class="lbl">{peak}</text>',
           f'<text x="{left - 6}" y="{top + plot_h}" text-anchor="end" class="lbl">0</text>']
    every = max(1, n // 8)
    for i, c in enumerate(counts):
        h = int(plot_h * c / peak) if c else 0
        x = left + i * slot + (slot - bar_w) / 2
        out.append(f'<rect x="{x:.1f}" y="{top + plot_h - h}" width="{bar_w:.1f}" height="{h}" fill="var(--accent)"><title>{esc(labels[i])}: {c}</title></rect>')
        if i % every == 0:
            out.append(f'<text x="{x + bar_w / 2:.1f}" y="{height - 18}" text-anchor="middle" class="lbl">{esc(labels[i][-5:] if len(labels[i]) > 10 else labels[i])}</text>')
    out.append("</svg>")
    return "".join(out)


# ------------------------------------------------------------------ render

CSS = """
:root{color-scheme:light dark;--bg:#f6f7f9;--card:#fff;--text:#1b1f24;--muted:#5b6571;--line:#d9dee5;--accent:#2f6fdb;
--crit:#b3261e;--high:#d9480f;--med:#b7791f;--low:#2b6cb0}
@media (prefers-color-scheme:dark){:root{--bg:#0f1318;--card:#171c23;--text:#e6e9ee;--muted:#9aa5b1;--line:#2a323c;--accent:#6ea0ff;
--crit:#ff6b60;--high:#ff9d57;--med:#f2c35b;--low:#7ab3f5}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
main{max-width:1100px;margin:0 auto;padding:24px 16px 48px}h1{margin:0 0 4px;font-size:24px}h2{font-size:16px;margin:0 0 12px}
.muted{color:var(--muted)}.grid{display:grid;gap:16px}.kpis{grid-template-columns:repeat(auto-fit,minmax(150px,1fr));margin:16px 0}
.two{grid-template-columns:repeat(auto-fit,minmax(340px,1fr))}.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px;min-width:0}
.kpi b{display:block;font-size:28px;line-height:1.1}.chart{width:100%;height:auto}.lbl{font-size:12px;fill:var(--muted)}.val{font-size:12px;fill:var(--text)}.wide{grid-column:1/-1}
.axis{stroke:var(--line);stroke-width:1}table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top;word-break:break-word}th{color:var(--muted);font-weight:600}
.scroll{overflow-x:auto}.badge{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;font-weight:700;color:#fff}
.b-critical{background:var(--crit)}.b-high{background:var(--high)}.b-medium{background:var(--med);color:#1b1f24}.b-low{background:var(--low)}
code{font:12px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}a{color:var(--accent)}
"""


def technique_cell(tid):
    name, tactic = technique_info(tid)
    if TECH_ID.match(tid):
        url = "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"
        return f'<a href="{esc(url)}" rel="noopener noreferrer">{esc(tid)}</a>', name, tactic
    return esc(tid), name, tactic


def render(alerts, title="SOC Alert Dashboard", skipped=0, now=None):
    now = now or datetime.now(timezone.utc)
    s = summarize(alerts)
    ordered = sorted(alerts, key=lambda a: (SEV_RANK[a["severity"]], -(a["time"].timestamp() if a["time"] else 0)))
    kpi = lambda label, value: f'<div class="card kpi"><span class="muted">{esc(label)}</span><b>{esc(value)}</b></div>'
    rows = []
    for a in ordered[:MAX_TABLE_ROWS]:
        techs = ", ".join(technique_cell(t)[0] for t in a["mitre"]) or "-"
        sample = f'<br><code>{esc(a["sample"][:240])}</code>' if a["sample"] else ""
        rows.append(f'<tr><td><span class="badge b-{a["severity"]}">{esc(a["severity"].upper())}</span></td>'
                    f'<td>{esc(a["time_text"] or "-")}</td><td>{esc(a["rule_id"])}</td><td>{esc(a["name"])}{sample}</td>'
                    f'<td>{esc(a["group"])}</td><td>{esc(a["evidence"])}</td><td>{techs}</td></tr>')
    trows = "".join(f'<tr><td>{technique_cell(t)[0]}</td><td>{esc(technique_cell(t)[1])}</td><td>{esc(technique_cell(t)[2])}</td><td>{n}</td></tr>'
                    for t, n in s["techniques"]) or '<tr><td colspan="4" class="muted">No ATT&amp;CK techniques tagged.</td></tr>'
    more = f'<p class="muted">Showing the first {MAX_TABLE_ROWS} of {len(ordered)} alerts, highest severity first.</p>' if len(ordered) > MAX_TABLE_ROWS else ""
    skipped_note = f'<p class="muted">{skipped} malformed alert(s) were skipped.</p>' if skipped else ""
    span = f'{esc(s["first_seen"])} to {esc(s["last_seen"])}' if s["first_seen"] else "no timestamps"
    sev_rows = [(k.upper(), v) for k, v in s["by_severity"].items()]
    sev_colors = {k.upper(): SEV_VAR[k] for k in SEV_ORDER}
    unit = s["timeline"]["unit"]
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{esc(CSP)}">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer">
<title>{esc(title)}</title><style>{CSS}</style></head>
<body><main>
<h1>{esc(title)}</h1>
<p class="muted">Alert window: {span} (UTC). Generated {esc(now.strftime("%Y-%m-%d %H:%M"))} UTC. Static page: no scripts, no network requests.</p>
{skipped_note}
<div class="grid kpis">{kpi("Total alerts", s["total"])}{kpi("Critical + high", s["by_severity"]["critical"] + s["by_severity"]["high"])}{kpi("Unique sources", s["unique_sources"])}{kpi("ATT&CK techniques", len(s["techniques"]))}</div>
<div class="grid two">
<section class="card"><h2>Alerts by severity</h2>{hbar_chart(sev_rows, "Alerts by severity", sev_colors)}</section>
<section class="card"><h2>Alerts by ATT&amp;CK tactic</h2>{hbar_chart(s["tactics"], "Alerts by ATT&CK tactic")}</section>
<section class="card"><h2>Top sources</h2>{hbar_chart(s["top_sources"], "Top alert sources")}</section>
<section class="card wide"><h2>Alerts over time (per {esc(unit)})</h2>{column_chart(s["timeline"]["labels"], s["timeline"]["counts"], "Alerts over time")}</section>
</div>
<section class="card" style="margin-top:16px"><h2>ATT&amp;CK techniques observed</h2><div class="scroll"><table><thead><tr><th>ID</th><th>Technique</th><th>Tactic</th><th>Alerts</th></tr></thead><tbody>{trows}</tbody></table></div></section>
<section class="card" style="margin-top:16px"><h2>Alerts</h2><div class="scroll"><table><thead><tr><th>Severity</th><th>Time</th><th>Rule</th><th>Alert</th><th>Source</th><th>Evidence</th><th>ATT&amp;CK</th></tr></thead><tbody>{"".join(rows)}</tbody></table></div>{more}</section>
</main></body></html>
"""


def make_console_safe():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass


def main(argv=None):
    make_console_safe()
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description="Generate a self-contained HTML SOC dashboard from alert JSON.")
    ap.add_argument("alerts", nargs="*", help="alert JSON file(s), e.g. output of detect.py --json")
    ap.add_argument("-o", "--output", default="dashboard.html")
    ap.add_argument("--title", default="SOC Alert Dashboard")
    ap.add_argument("--demo", action="store_true", help="use the bundled sample alerts")
    ap.add_argument("--open", action="store_true", help="open the dashboard in your browser when done")
    ap.add_argument("--summary-json", action="store_true", help="print the computed summary as JSON")
    args = ap.parse_args(argv)

    paths = list(args.alerts) + ([os.path.join(here, "samples", "sample_alerts.json")] if args.demo else [])
    if not paths:
        ap.error("give alert JSON file(s) or use --demo")
    try:
        alerts, skipped = load_alerts(paths)
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if not alerts:
        print("error: no valid alerts found (each needs rule_id, name and a severity of critical/high/medium/low)", file=sys.stderr)
        return 2
    page = render(alerts, args.title, skipped)
    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write(page)
    if args.summary_json:
        print(json.dumps(summarize(alerts), indent=2))
    print(f"Wrote {args.output}: {len(alerts)} alert(s)" + (f", {skipped} skipped" if skipped else "") + ".")
    if args.open:
        import pathlib
        import webbrowser
        webbrowser.open(pathlib.Path(args.output).resolve().as_uri())
    return 0


if __name__ == "__main__":
    sys.exit(main())
