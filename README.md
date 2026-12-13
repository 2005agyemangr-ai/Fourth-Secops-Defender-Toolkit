# Fourth Secops Defender Toolkit

![Security Pipeline](https://github.com/2005agyemangr-ai/Fourth-Secops-Defender-Toolkit/actions/workflows/security.yml/badge.svg)
![CodeQL](https://github.com/2005agyemangr-ai/Fourth-Secops-Defender-Toolkit/actions/workflows/codeql.yml/badge.svg)

Five **standard-library-only** Python projects for defensive security, plus the CI pipeline that protects them. This toolkit moves from *finding* problems to *explaining and reporting* them: judge a link, scan files with your own rule language, visualise alerts, turn a scan into a risk report, and audit cloud configuration. **Nothing here contacts the systems it analyses.**

| # | Project | What it does | Tests |
|---|---|---|---|
| 01 | [`phishing-url-detector`](01-phishing-url-detector) | Scores URLs offline: lookalike domains, homograph tricks, obfuscated IPs, `user@host` spoofing | 25 |
| 02 | [`yara-lite-scanner`](02-yara-lite-scanner) | A YARA-style rule language and engine, written from scratch, with 8 bundled detection rules | 31 |
| 03 | [`soc-dashboard`](03-soc-dashboard) | Alert JSON to one self-contained, script-free, XSS-proof HTML dashboard | 25 |
| 04 | [`vuln-report-builder`](04-vuln-report-builder) | Port-scan results to a prioritised report that separates *exposure* from *unverified banner matches* | 29 |
| 05 | [`cloud-config-auditor`](05-cloud-config-auditor) | Offline audit of exported AWS IAM policies, security groups and credential reports | 42 |
| - | [`ci-security-tools`](ci-security-tools) | Workflow linter and fail-closed security gate behind the CI | 24 |

## How it connects to the earlier toolkits
```
 2nd toolkit  detect.py ──alerts.json──▶ 03 soc-dashboard ──▶ soc.html
 3rd toolkit  portscan.py ──scan.json──▶ 04 vuln-report-builder ──▶ report.md
 2nd toolkit  phishing email analyzer  ──links──▶ 01 phishing-url-detector
 3rd toolkit  docker checker  ~ same rule style ~  05 cloud-config-auditor
 02 yara-lite-scanner --alerts-json ──▶ 03 soc-dashboard
```

## Quick start
```bash
git clone https://github.com/2005agyemangr-ai/Fourth-Secops-Defender-Toolkit.git
cd Fourth-Secops-Defender-Toolkit
python --version                                   # 3.9 or newer; the projects need no pip installs
python run_tests.py                                # all 176 tests, on Windows/macOS/Linux
python 01-phishing-url-detector/urlcheck.py --demo
python 02-yara-lite-scanner/yarascan.py --demo
python 03-soc-dashboard/socdash.py --demo --open   # opens dashboard.html in your browser
python 04-vuln-report-builder/vulnreport.py --demo
python 05-cloud-config-auditor/cloudaudit.py --demo
```
The optional security-pipeline tooling needs packages: `python -m pip install -r requirements-dev.txt`.

### Windows / macOS / Linux notes
- Commands use `python`. On macOS/Linux use `python3` if `python` is not found; on Windows `py` also works.
- The code was checked against Windows-style CRLF line endings, consoles that cannot print non-ASCII characters, and Python 3.9 syntax.
- Every demo works with no setup. Sample data that looks like malware is generated at runtime, so antivirus software has nothing to quarantine.

### Troubleshooting
| Symptom | Cause / fix |
|---|---|
| `python` not recognised | Install Python from python.org (tick "Add to PATH") or use `py` |
| `run_local.py`: "Missing: bandit" | `python -m pip install -r requirements-dev.txt` |
| `socdash.py --open` shows nothing | Open the generated `dashboard.html` manually |
| A demo exits with code 1 | Intended: these tools exit `1` when they *find* something (that is how CI uses them) |

## Verification
- **176 unit tests** run on Python 3.10 and 3.12 in CI.
- A **security gate** (Bandit, pip-audit, gitleaks, CodeQL, workflow audit) must pass; every action is pinned to a commit SHA.
- The dashboard's XSS defences are proven in a real browser (optional test), and the URL and cloud tools have tests that patch the network to raise if they ever try to connect.

## Responsible use
For **defensive** purposes only. Analyse only links, files, scan data and cloud exports you are authorised to assess. Everything in `samples/` and `examples/` is fictional (documentation IP ranges, `example.*` domains, AWS's `123456789012` placeholder account) or deliberately insecure demo material and must never be deployed. See [SECURITY.md](SECURITY.md).

## License
MIT. See [LICENSE](LICENSE).
