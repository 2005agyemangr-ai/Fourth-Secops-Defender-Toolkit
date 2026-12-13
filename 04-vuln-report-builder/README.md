# 04 · Vulnerability Report Builder

Turns port-scan results into a **prioritised, readable risk report** (Markdown, HTML or JSON). It reads the JSON that the port scanner from the third toolkit produces, so the two form one workflow: *scan, then report*.

```bash
python portscan.py 192.168.56.0/24 --banner --json > scan.json     # third toolkit (authorised networks only)
python vulnreport.py scan.json -o report.md --scope internal
```

## It is deliberately careful about what it claims
| It says | It means |
|---|---|
| **Exposure** | The service is reachable. This alone does *not* prove a vulnerability. |
| **Banner match** | The advertised version is associated with a known CVE. Banners can be spoofed or patched without a version change (distributions backport fixes), so every such finding says **verify before acting**. |
| **Priority score (0-10)** | Ranks what to look at first. It is **not CVSS**. |

Scoring: critical 9, high 7, medium 5, low 3, info 1; **+0.5** for a banner match; **+1.0** if you pass `--scope external` (reachable from the internet); capped at 10.

Examples of nuance the report applies: a Redis banner of `-NOAUTH Authentication required.` is rated *medium* (authentication appears enforced) while `+PONG` is *critical* (answered without credentials); OpenSSH 8.4 matches neither the old-version nor the regreSSHion range, and 9.8 is correctly treated as fixed.

## What is in the report
Executive summary and "look at these first", a host table, a findings table, per-finding details (evidence banner, references such as `CVE-2011-2523` / `CWE-306`, why it matters, recommended action), a de-duplicated **remediation checklist** grouped by action, and a "method and limits" section.

## Usage
```bash
python vulnreport.py --demo                        # bundled sample scan (15 findings, 4 hosts)
python vulnreport.py scan.json --format html -o report.html --title "Lab exposure" --assessor "Your Name"
python vulnreport.py scan.json --format json
python vulnreport.py a.json b.csv --scope external --fail-on high     # CI: exit 1 if a high+ finding exists
```
Inputs: port-scanner JSON, a plain list of `{host, port, service, banner}`, or a CSV with those columns. Closed/filtered ports are ignored and duplicate host:port pairs are merged.

## Known limits
- The knowledge base is small and hand-curated (7 banner rules, 27 service exposures), not a vulnerability feed. Use it to learn and to triage, not as a scanner replacement (Nessus, OpenVAS, Nuclei).
- The port scanner records only the first banner line, so HTTP `Server:` versions are not captured; SSH, FTP and SMTP banners work well. Supply a CSV from another tool for HTTP versions.

## Tests
```bash
python -m unittest discover -s tests -v     # 29 tests
```
Includes hostile banners (`<script>`, markdown injection, pipe characters) against both the HTML and Markdown renderers, and a fixture captured from the real port scanner.

## Skills demonstrated
Risk prioritisation, security reporting, CVE/CWE literacy, output encoding, honest handling of uncertainty.

> Only produce reports for networks you are authorised to assess.
