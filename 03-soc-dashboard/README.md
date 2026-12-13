# 03 · SOC Dashboard Generator

Turns alert JSON into **one self-contained HTML dashboard**: severity and tactic breakdowns, top sources, an alerts-over-time chart, a MITRE ATT&CK technique table and the full alert list. It consumes the output of the detection engine from the second toolkit (`detect.py --json`), or any list of alerts with a `rule_id`, `name` and `severity`.

![Dashboard screenshot](docs/dashboard.png)

## Why it is safe to open
Alert text is **attacker-controlled** (usernames, URLs and log lines come from whoever attacked you), so a naive dashboard is a stored-XSS bug waiting to happen. This one:
- HTML-escapes every dynamic value, and only links ATT&CK IDs that match `T####` / `T####.###`;
- draws charts server-side as inline SVG, so the page contains **no JavaScript at all**;
- ships a Content-Security-Policy (`default-src 'none'`) that forbids scripts and network requests;
- follows light/dark mode and has no horizontal overflow on a phone.

The sample data deliberately includes `<script>`, `<img onerror>` and `<svg onload>` payloads. They appear as harmless text in the table, and an optional test loads the page in a real browser to prove no dialog ever fires.

## Usage
```bash
python socdash.py --demo                              # writes dashboard.html from the bundled sample
python socdash.py alerts.json -o soc.html --open      # open it in your browser
python socdash.py a.json b.json --title "Week 49"     # merge several sources
python socdash.py alerts.json --summary-json          # print computed counts too
```
End-to-end with the other tools:
```bash
python detect.py /var/log/auth.log --json > alerts.json      # second toolkit: detection engine
python socdash.py alerts.json -o soc.html --open

python ../02-yara-lite-scanner/yarascan.py some_folder --alerts-json > yara.json   # file-scan detections too
python socdash.py alerts.json yara.json -o soc.html                               # merge both sources
```
Input is forgiving: malformed alerts are skipped and counted, time formats `YYYY-MM-DD HH:MM:SS`, ISO 8601 and `Z`/offset times are understood, and the timeline switches between hourly, daily and weekly buckets from the time span. The table shows the 200 highest-severity alerts.

## Tests
```bash
python -m unittest discover -s tests -v                          # 25 tests (1 skipped)
SOCDASH_BROWSER_TESTS=1 python -m unittest discover -s tests -v  # also runs the real-browser XSS test (needs playwright + chromium)
```

## Skills demonstrated
Secure HTML generation (output encoding, CSP), data visualisation without a framework, SOC reporting and ATT&CK mapping, time-series bucketing.
