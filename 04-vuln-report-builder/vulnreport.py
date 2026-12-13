#!/usr/bin/env python3
"""vulnreport.py - turn port-scan results into a prioritised, readable risk report (Markdown, HTML or JSON).

Input: JSON from the port scanner (`portscan.py --json`), a list of {host, port, service, banner} objects,
or a CSV with those columns. Everything is analysed OFFLINE from the scan data; nothing is probed.

Honesty rules baked into the report:
  * An open port is an EXPOSURE finding ("this service is reachable"), not proof of a vulnerability.
  * A BANNER-MATCH finding means the advertised version is associated with a known CVE. Banners can be
    spoofed, hidden, or patched without a version change (distributions backport fixes), so every such
    finding says "verify". Nothing here is a confirmed vulnerability.
  * The 0-10 "priority score" ranks what to look at first. It is NOT a CVSS score.
"""
import argparse
import csv
import html
import io
import json
import os
import re
import sys
from datetime import datetime, timezone

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
SEV_RANK = {s: i for i, s in enumerate(SEV_ORDER)}
BASE_SCORE = {"critical": 9.0, "high": 7.0, "medium": 5.0, "low": 3.0, "info": 1.0}

# service -> (title, severity, why it matters, remediation, references)
EXPOSURES = {
    "ftp": ("FTP service reachable", "medium", "FTP sends credentials and data in clear text.",
            "Replace with SFTP/FTPS, disable anonymous login, and restrict access by firewall.", ["CWE-319"]),
    "telnet": ("Telnet service reachable", "high", "Telnet is unencrypted and obsolete; credentials can be sniffed.",
               "Disable Telnet and use SSH with key-based authentication.", ["CWE-319"]),
    "ssh": ("SSH service reachable", "low", "SSH is the standard admin channel but is heavily brute-forced when exposed.",
            "Use key-based authentication, disable root login, restrict source addresses, and enable rate limiting.", []),
    "smtp": ("SMTP service reachable", "low", "Mail servers can be abused as open relays or for user enumeration.",
             "Confirm the server is not an open relay and requires authentication/TLS for submission.", []),
    "dns": ("DNS service reachable", "low", "Recursive or unrestricted DNS can be abused for amplification attacks.",
            "Disable open recursion and restrict zone transfers.", []),
    "http": ("Unencrypted web service (HTTP)", "low", "Traffic and logins over HTTP can be read or modified in transit.",
             "Redirect to HTTPS and enable HSTS.", ["CWE-319"]),
    "http-alt": ("Alternate web service reachable", "low", "Management or development web interfaces are often left exposed.",
                 "Confirm this interface is intended to be reachable; require authentication and TLS.", []),
    "http-proxy": ("Web proxy/alternate HTTP port reachable", "low", "Open proxies can be abused to relay attacks.",
                   "Restrict to trusted clients and require authentication.", []),
    "https": ("HTTPS web service reachable", "info", "Expected for web servers; review TLS configuration separately.",
              "Check certificate validity and disable legacy TLS versions.", []),
    "https-alt": ("Alternate HTTPS service reachable", "info", "Review what this interface exposes.",
                  "Confirm it is intended to be reachable and requires authentication.", []),
    "pop3": ("POP3 service reachable", "medium", "Plain POP3 transmits credentials unencrypted.", "Use POP3S/IMAPS only.", ["CWE-319"]),
    "imap": ("IMAP service reachable", "medium", "Plain IMAP transmits credentials unencrypted.", "Use IMAPS or STARTTLS enforcement.", ["CWE-319"]),
    "rpcbind": ("RPC portmapper reachable", "medium", "rpcbind reveals services and can be used for amplification.",
                "Block at the firewall unless NFS/NIS is required.", []),
    "msrpc": ("Microsoft RPC reachable", "medium", "MSRPC exposure widens the attack surface of Windows hosts.",
              "Block at the network perimeter and between untrusted segments.", []),
    "netbios": ("NetBIOS service reachable", "medium", "NetBIOS leaks host and user information.",
                "Disable NetBIOS over TCP/IP and block ports 137-139 at the firewall.", []),
    "smb": ("SMB file-sharing service reachable", "high", "SMB has been a major ransomware and worm vector; it should not be broadly reachable.",
            "Block at the perimeter, disable SMBv1, patch the host, and restrict to required clients.", ["CWE-284"]),
    "rdp": ("Remote Desktop (RDP) reachable", "high", "RDP is a common ransomware entry point and is heavily brute-forced.",
            "Do not expose RDP; use a VPN or gateway with MFA, enable NLA, and patch the host.", ["CWE-307"]),
    "vnc": ("VNC remote access reachable", "high", "VNC often uses weak or no authentication and weak encryption.",
            "Tunnel through SSH/VPN, require strong authentication, or disable.", ["CWE-306"]),
    "mssql": ("Microsoft SQL Server reachable", "high", "Database services should not be reachable from general networks.",
              "Restrict to application servers by firewall and require encrypted connections.", ["CWE-284"]),
    "oracle": ("Oracle database listener reachable", "high", "Database services should not be reachable from general networks.",
               "Restrict to application servers by firewall.", ["CWE-284"]),
    "mysql": ("MySQL/MariaDB reachable", "high", "Database services should not be reachable from general networks.",
              "Bind to localhost or a private interface and restrict by firewall.", ["CWE-284"]),
    "postgresql": ("PostgreSQL reachable", "high", "Database services should not be reachable from general networks.",
                   "Restrict listen_addresses and pg_hba.conf to required hosts.", ["CWE-284"]),
    "redis": ("Redis reachable", "high", "Redis is frequently deployed without authentication and can lead to data theft or host compromise.",
              "Bind to localhost, require a strong password/ACLs, and firewall the port.", ["CWE-306"]),
    "memcached": ("Memcached reachable", "high", "Exposed memcached leaks cached data and enables amplification attacks.",
                  "Bind to localhost and firewall the port; disable UDP.", ["CWE-306"]),
    "mongodb": ("MongoDB reachable", "high", "MongoDB instances have often been exposed without authentication.",
                "Enable authentication, bind to private interfaces, and firewall the port.", ["CWE-306"]),
    "elasticsearch": ("Elasticsearch reachable", "high", "Exposed Elasticsearch has repeatedly leaked data and can allow remote changes.",
                      "Enable security features/authentication and restrict network access.", ["CWE-306"]),
    "docker-api": ("Docker Engine API reachable", "critical", "An unauthenticated Docker API is equivalent to remote root on the host.",
                   "Disable the TCP listener or protect it with mutual TLS; never expose 2375 to a network.", ["CWE-306"]),
}
UNKNOWN = ("Unidentified service reachable", "info", "An open port with no recognised service.",
           "Identify the service and close the port if it is not needed.", [])

# Banner rules: (regex, predicate on version tuple or None, title, severity, CVE, note, remediation)
BANNER_RULES = [
    (r"vsFTPd\s+(\d+(?:\.\d+)*)", lambda v: v == (2, 3, 4), "vsFTPd 2.3.4 banner (backdoored release)", "critical", "CVE-2011-2523",
     "Version 2.3.4 shipped briefly with a backdoor.", "Upgrade vsFTPd from a trusted source and verify package integrity."),
    (r"OpenSSH_(\d+(?:\.\d+)*)", lambda v: v < (7, 7), "OpenSSH older than 7.7 (user enumeration)", "medium", "CVE-2018-15473",
     "Versions before 7.7 allow valid usernames to be guessed. Distribution packages often backport the fix without changing the banner.",
     "Update OpenSSH or confirm the distribution package includes the fix."),
    (r"OpenSSH_(\d+(?:\.\d+)*)", lambda v: (8, 5) <= v < (9, 8), "OpenSSH 8.5-9.7 (regreSSHion signal handler race)", "high", "CVE-2024-6387",
     "Versions 8.5 through 9.7 are in the affected range for a remote race condition. Many distributions have patched builds with the same banner.",
     "Update to OpenSSH 9.8 or a distribution build that lists the fix."),
    (r"Apache/(\d+(?:\.\d+)*)", lambda v: v == (2, 4, 49), "Apache httpd 2.4.49 (path traversal / possible RCE)", "critical", "CVE-2021-41773",
     "This exact release contains a path-traversal flaw that can lead to code execution when mod_cgi is enabled.", "Upgrade to a current 2.4.x release."),
    (r"Apache/(\d+(?:\.\d+)*)", lambda v: v == (2, 4, 50), "Apache httpd 2.4.50 (incomplete fix, path traversal)", "critical", "CVE-2021-42013",
     "The fix in 2.4.50 was incomplete.", "Upgrade to a current 2.4.x release."),
    (r"ProFTPD\s+(\d+(?:\.\d+)*)(?![a-z0-9.])", lambda v: v == (1, 3, 5), "ProFTPD 1.3.5 (mod_copy unauthenticated file copy)", "high", "CVE-2015-3306",
     "Exploitable when mod_copy is enabled.", "Upgrade ProFTPD or disable mod_copy."),
    (r"Microsoft-IIS/(\d+(?:\.\d+)*)", lambda v: v == (6, 0), "Microsoft IIS 6.0 (end of life, WebDAV buffer overflow)", "high", "CVE-2017-7269",
     "IIS 6.0 is unsupported and has a known WebDAV remote code execution flaw.", "Migrate to a supported Windows Server and IIS release."),
]


def version_tuple(text):
    return tuple(int(p) for p in text.split(".") if p.isdigit())


# ------------------------------------------------------------------ loading

def load_records(path):
    with open(path, encoding="utf-8", newline="") as fh:
        raw = fh.read()
    if path.lower().endswith(".csv"):
        rows = list(csv.DictReader(io.StringIO(raw)))
    else:
        data = json.loads(raw)
        rows = data.get("results", []) if isinstance(data, dict) else data
        if not isinstance(rows, list):
            raise ValueError(f"{path}: expected a list of results or an object with a 'results' list")
    return rows


def normalize(row):
    """Return {host, port, service, banner} for an OPEN port, else None."""
    if not isinstance(row, dict):
        return None
    state = str(row.get("state", "open")).lower()
    try:
        port = int(row.get("port"))
    except (TypeError, ValueError):
        return None
    host = str(row.get("host") or "").strip()
    if state != "open" or not host or not 0 < port < 65536:
        return None
    return {"host": host, "port": port, "service": str(row.get("service") or "unknown").lower(),
            "banner": str(row.get("banner") or "")}


# ----------------------------------------------------------------- analysis

def clamp_score(x):
    return round(min(10.0, x), 1)


def build_findings(records, scope="internal"):
    findings = []
    external = 1.0 if scope == "external" else 0.0
    for rec in records:
        title, sev, why, fix, refs = EXPOSURES.get(rec["service"], UNKNOWN)
        if rec["service"] == "redis":
            low = rec["banner"].lower()
            if "noauth" in low or "denied" in low:
                title, sev = "Redis reachable (authentication appears enforced)", "medium"
                why = "Redis answered with an authentication error, so access control seems to be on. The service should still not be broadly reachable."
            elif "+pong" in low or low.startswith("+ok"):
                title, sev = "Redis reachable WITHOUT authentication", "critical"
                why = "Redis answered a command without credentials, which can lead to data theft or host compromise."
        findings.append({"host": rec["host"], "port": rec["port"], "service": rec["service"], "kind": "exposure",
                         "title": title, "severity": sev, "score": clamp_score(BASE_SCORE[sev] + external),
                         "evidence": rec["banner"], "description": why, "remediation": fix, "references": refs,
                         "confidence": "Exposure: the service is reachable. This alone does not prove a vulnerability."})
        for rx, pred, rtitle, rsev, cve, note, rfix in BANNER_RULES:
            m = re.search(rx, rec["banner"], re.I)
            if m and pred(version_tuple(m.group(1))):
                findings.append({"host": rec["host"], "port": rec["port"], "service": rec["service"], "kind": "banner-match",
                                 "title": rtitle, "severity": rsev, "score": clamp_score(BASE_SCORE[rsev] + 0.5 + external),
                                 "evidence": rec["banner"], "description": note, "remediation": rfix, "references": [cve],
                                 "confidence": "Banner match: unverified. The advertised version is associated with this CVE; "
                                               "banners can be spoofed or patched without a version change. Verify before acting."})
    findings.sort(key=lambda f: (-f["score"], SEV_RANK[f["severity"]], f["host"], f["port"]))
    for i, f in enumerate(findings, 1):
        f["id"] = f"VR-{i:03d}"
    return findings


def summarize(findings, records):
    counts = {s: sum(f["severity"] == s for f in findings) for s in SEV_ORDER}
    hosts = {}
    for rec in records:
        hosts.setdefault(rec["host"], {"open_ports": 0, "worst": "info", "worst_score": 0.0})["open_ports"] += 1
    for f in findings:                       # findings are sorted best-first, so the first per host is its worst
        h = hosts[f["host"]]
        if f["score"] > h["worst_score"]:
            h["worst_score"], h["worst"] = f["score"], f["severity"]
    remediation = {}
    for f in findings:
        remediation.setdefault(f["remediation"], []).append(f)
    checklist = sorted(({"action": a, "top_score": max(x["score"] for x in fs), "targets": sorted({f"{x['host']}:{x['port']}" for x in fs})}
                        for a, fs in remediation.items()), key=lambda c: -c["top_score"])
    return {"counts": counts, "hosts": dict(sorted(hosts.items(), key=lambda kv: -kv[1]["worst_score"])),
            "open_ports": len(records), "checklist": checklist}


# ---------------------------------------------------------------- rendering

DISCLAIMER = ("This report was generated automatically from port-scan data. It lists reachable services and, where a banner "
              "matched, a known CVE for the advertised version. It does not confirm exploitability. The priority score ranks "
              "what to examine first and is not a CVSS score. Verify findings before reporting them as vulnerabilities.")


def md_escape(text):
    return re.sub(r"([\\`*_{}\[\]<>|#])", r"\\\1", str(text)).replace("\n", " ")


def render_markdown(title, findings, summary, scope, assessor, now):
    c = summary["counts"]
    out = [f"# {md_escape(title)}", "",
           f"*Generated {now.strftime('%Y-%m-%d %H:%M')} UTC | scope: {scope} | prepared by: {md_escape(assessor)}*", "",
           f"> {DISCLAIMER}", "", "## Executive summary", ""]
    if not findings:
        out += ["No open ports were found in the supplied scan data, so there is nothing to report.", ""]
    else:
        out += [f"The scan data shows **{summary['open_ports']} open port(s)** on **{len(summary['hosts'])} host(s)**, "
                f"producing **{len(findings)} finding(s)**: " + ", ".join(f"{c[s]} {s}" for s in SEV_ORDER if c[s]) + ".", ""]
        out += ["**Look at these first:**", ""]
        out += [f"{i}. `{f['host']}:{f['port']}` - {md_escape(f['title'])} (priority {f['score']})" for i, f in enumerate(findings[:3], 1)]
        out += ["", "## Hosts", "", "| Host | Open ports | Highest priority |", "|---|---|---|"]
        out += [f"| {md_escape(h)} | {v['open_ports']} | {v['worst_score']} |" for h, v in summary["hosts"].items()]
        out += ["", "## Findings", "", "| ID | Priority | Severity | Host:Port | Finding | Type |", "|---|---|---|---|---|---|"]
        out += [f"| {f['id']} | {f['score']} | {f['severity']} | {md_escape(f['host'])}:{f['port']} | {md_escape(f['title'])} | {f['kind']} |" for f in findings]
        out += ["", "## Details", ""]
        for f in findings:
            out += [f"### {f['id']}: {md_escape(f['title'])}", "",
                    f"- **Where:** `{md_escape(f['host'])}:{f['port']}` ({md_escape(f['service'])})",
                    f"- **Severity / priority:** {f['severity']} / {f['score']}",
                    f"- **Confidence:** {f['confidence']}"]
            if f["evidence"]:
                out.append(f"- **Evidence (banner):** `{md_escape(f['evidence'])[:160]}`")
            if f["references"]:
                out.append(f"- **References:** {', '.join(f['references'])}")
            out += [f"- **Why it matters:** {md_escape(f['description'])}", f"- **Recommended action:** {md_escape(f['remediation'])}", ""]
        out += ["## Remediation checklist", ""]
        out += [f"- [ ] {md_escape(x['action'])} _(affects: {', '.join(x['targets'])})_" for x in summary["checklist"]]
        out.append("")
    out += ["## Method and limits", "",
            "- Source: open ports and banners reported by a TCP connect scan. No exploitation or vulnerability testing was performed.",
            "- Banner-based findings rely on advertised versions; backported patches and spoofed banners cause false positives and negatives.",
            "- Closed and filtered ports are not listed. A port that is closed to the scanner may be open from other networks.", ""]
    return "\n".join(out)


def render_html(title, findings, summary, scope, assessor, now):
    e = lambda x: html.escape(str(x), quote=True)
    css = ("body{font:15px/1.5 system-ui,Segoe UI,sans-serif;max-width:980px;margin:24px auto;padding:0 16px;color:#1b1f24}"
           "table{border-collapse:collapse;width:100%;margin:8px 0 20px}th,td{border:1px solid #d0d7de;padding:6px 8px;text-align:left;vertical-align:top}"
           "th{background:#f3f4f6}.sev{font-weight:700;padding:1px 8px;border-radius:999px;color:#fff}.critical{background:#b3261e}.high{background:#d9480f}"
           ".medium{background:#a76a00}.low{background:#2b6cb0}.info{background:#57606a}.note{background:#fff8e1;border:1px solid #ecd9a0;padding:10px;border-radius:8px}"
           "code{font:13px ui-monospace,Consolas,monospace}@media(prefers-color-scheme:dark){body{background:#0f1318;color:#e6e9ee}th{background:#1b222b}"
           "th,td{border-color:#2a323c}.note{background:#2a2410;border-color:#5a4c1a}}")
    rows = "".join(f'<tr><td>{e(f["id"])}</td><td>{f["score"]}</td><td><span class="sev {e(f["severity"])}">{e(f["severity"])}</span></td>'
                   f'<td><code>{e(f["host"])}:{f["port"]}</code></td><td>{e(f["title"])}</td><td>{e(f["kind"])}</td></tr>' for f in findings)
    details = "".join(f'<h3>{e(f["id"])}: {e(f["title"])}</h3><ul><li><b>Where:</b> <code>{e(f["host"])}:{f["port"]}</code> ({e(f["service"])})</li>'
                      f'<li><b>Confidence:</b> {e(f["confidence"])}</li>'
                      + (f'<li><b>Evidence (banner):</b> <code>{e(f["evidence"][:160])}</code></li>' if f["evidence"] else "")
                      + (f'<li><b>References:</b> {e(", ".join(f["references"]))}</li>' if f["references"] else "")
                      + f'<li><b>Why it matters:</b> {e(f["description"])}</li><li><b>Recommended action:</b> {e(f["remediation"])}</li></ul>' for f in findings)
    todo = "".join(f'<li>{e(x["action"])} <i>(affects: {e(", ".join(x["targets"]))})</i></li>' for x in summary["checklist"])
    hosts = "".join(f'<tr><td>{e(h)}</td><td>{v["open_ports"]}</td><td>{v["worst_score"]}</td></tr>' for h, v in summary["hosts"].items())
    c = summary["counts"]
    headline = (f'{summary["open_ports"]} open port(s) on {len(summary["hosts"])} host(s) produced {len(findings)} finding(s): '
                + ", ".join(f"{c[s]} {s}" for s in SEV_ORDER if c[s])) if findings else "No open ports were found in the supplied scan data."
    body = (f'<h2>Hosts</h2><table><tr><th>Host</th><th>Open ports</th><th>Highest priority</th></tr>{hosts}</table>'
            f'<h2>Findings</h2><table><tr><th>ID</th><th>Priority</th><th>Severity</th><th>Host:Port</th><th>Finding</th><th>Type</th></tr>{rows}</table>'
            f'<h2>Details</h2>{details}<h2>Remediation checklist</h2><ul>{todo}</ul>') if findings else ""
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1"><title>{e(title)}</title><style>{css}</style></head><body>'
            f'<h1>{e(title)}</h1><p><i>Generated {e(now.strftime("%Y-%m-%d %H:%M"))} UTC | scope: {e(scope)} | prepared by: {e(assessor)}</i></p>'
            f'<p class="note">{e(DISCLAIMER)}</p><h2>Executive summary</h2><p>{e(headline)}</p>{body}'
            f'<h2>Method and limits</h2><ul><li>Source: open ports and banners from a TCP connect scan; no exploitation was performed.</li>'
            f'<li>Banner-based findings rely on advertised versions; backported patches and spoofed banners cause errors.</li>'
            f'<li>Closed and filtered ports are not listed.</li></ul></body></html>')


def make_console_safe():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass


def main(argv=None):
    make_console_safe()
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description="Build a prioritised risk report from port-scan results.")
    ap.add_argument("inputs", nargs="*", help="portscan JSON (or CSV) file(s)")
    ap.add_argument("--demo", action="store_true", help="use the bundled sample scan")
    ap.add_argument("--format", choices=["md", "html", "json"], default="md")
    ap.add_argument("-o", "--output", help="write the report to this file (default: print)")
    ap.add_argument("--scope", choices=["internal", "external"], default="internal",
                    help="external = reachable from the internet: raises every priority by 1.0")
    ap.add_argument("--title", default="Network Exposure Report")
    ap.add_argument("--assessor", default="(not specified)")
    ap.add_argument("--fail-on", choices=["critical", "high", "medium"], help="exit 1 if a finding of this severity or worse exists")
    args = ap.parse_args(argv)

    paths = list(args.inputs) + ([os.path.join(here, "samples", "portscan_sample.json")] if args.demo else [])
    if not paths:
        ap.error("give scan file(s) or use --demo")
    try:
        records = [r for p in paths for r in map(normalize, load_records(p)) if r]
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    seen, unique = set(), []
    for r in records:
        key = (r["host"], r["port"])
        if key not in seen:
            seen.add(key)
            unique.append(r)
    findings = build_findings(unique, args.scope)
    summary = summarize(findings, unique)
    now = datetime.now(timezone.utc)
    if args.format == "json":
        report = json.dumps({"title": args.title, "scope": args.scope, "generated": now.isoformat(), "disclaimer": DISCLAIMER,
                             "summary": summary, "findings": findings}, indent=2)
    elif args.format == "html":
        report = render_html(args.title, findings, summary, args.scope, args.assessor, now)
    else:
        report = render_markdown(args.title, findings, summary, args.scope, args.assessor, now)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(report)
        print(f"Wrote {args.output}: {len(findings)} finding(s) across {len(summary['hosts'])} host(s).")
    else:
        print(report)
    if args.fail_on:
        limit = SEV_RANK[args.fail_on]
        if any(SEV_RANK[f["severity"]] <= limit for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
