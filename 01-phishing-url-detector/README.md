# 01 · Phishing URL Detector

Triage suspicious links **without ever opening them**. `urlcheck.py` reads only the text of a URL and scores it from 0 to 100, explains every point it awards, and prints a *defanged* version (`hxxps://evil[.]example`) that is safe to paste into a ticket or chat. It builds on the email analyzer from the second toolkit: that tool flags a bad message, this one judges the links inside it.

## What it checks
| Signal | Example | Points |
|---|---|---|
| Credentials trick (`user@host`) | `https://paypal.com@evil.example` | 25, +20 if the text before `@` looks like a domain, +15 if it is a brand |
| Raw IP host, including obfuscated forms | `http://192.0.2.45/`, `http://3221225985/` (decimal), `0xC0A80101`, `0300.0250.0.1` | 25 / 35 |
| Punycode and mixed-script (homograph) hosts | `xn--pple-43d.com` shows as `аpple.com` (Cyrillic а) | 25 + 30 |
| Brand impersonation | `login-appleid.example.zip` | 35 |
| Lookalike spelling (leetspeak, `rn`→`m`, confusable letters) | `paypa1-secure-login.top`, `rnicrosoft-support.click` | 35 |
| Typosquat of a brand name | `gooogle.com`, `paypall.com` | 30 |
| Brand only in the path | `http://192.0.2.45/paypal/login.php` | 15-20 |
| High-abuse TLD, URL shortener, many subdomains, many hyphens | `.top` `.click` `.zip`, `bit.ly` | 5-15 |
| Credential-lure words (`login`, `verify`, `account`...), login over plain `http` | | 5-25 |
| Open-redirect parameters, heavy percent-encoding, odd ports, `javascript:`/`data:` schemes | `?next=https://evil.example` | 5-40 |

Verdicts: **likely phishing** (60+), **suspicious** (30-59), **low risk** (below 30). Exit code is `1` if any URL is likely phishing, so it works in scripts.

## Usage
```bash
python urlcheck.py --demo                                  # bundled sample list
python urlcheck.py "https://paypal.com@evil.example/login" # one or more URLs
python urlcheck.py --file links.txt --quiet                # one URL per line, hide low-risk ones
python urlcheck.py --file links.txt --json > report.json
```
Real output from the demo:
```
[LOW RISK       ]   5  hxxps://www[.]paypal[.]com/signin
[LIKELY PHISHING]  70  hxxp://paypa1-secure-login[.]top/verify/account
      +35  Lookalike of 'paypal': 'paypa1-secure-login.top' uses look-alike characters or spelling tricks
      +15  Credential-lure keywords: account, login, secure, verify
      +10  High-abuse TLD '.top'
      +10  Login-style URL without HTTPS
[LIKELY PHISHING]  95  hxxps://xn--pple-43d[.]com/signin
      +35  Lookalike of 'apple': 'аpple.com' uses look-alike characters or spelling tricks
      +30  Mixed scripts in host (CYRILLIC): homograph attack pattern
      +25  Punycode host (possible lookalike): displays as 'аpple.com'
      +5   Credential-lure keyword: signin
[SUSPICIOUS     ]  40  hxxp://bit[.]ly/verify-account

16 URL(s): 8 likely phishing, 1 suspicious, 7 low risk. (No network requests were made.)
```

## Measured limitations
- **Brand names inside innocent domains are over-flagged.** `applebees.com` and `googleplex-cafe.example.org` both score *suspicious* (35). They never reach *likely phishing*, and a test pins that behaviour. The trade-off is deliberate: a regex cannot tell "apple" the brand from "apple" the word.
- Legitimate login pages (`accounts.google.com/signin`, `facebook.com/login`, `signin.aws.amazon.com`) stay **low risk**, because the legitimate-domain list recognises them. The list is small; add the brands you care about in `BRANDS`.
- A new phishing domain with no lookalike tricks, on a normal TLD, will look clean. This is a triage aid, not a reputation service: it never checks blocklists, WHOIS age or page content. Pair it with those.

## Tests
```bash
python -m unittest discover -s tests -v     # 25 tests
```
Includes known-legitimate URLs that must stay low risk, and a test that **patches the network to raise** if analysis ever tries to connect.

## Skills demonstrated
URL parsing, Unicode and homograph awareness, edit-distance typosquat detection, defensive output (defanging), honest false-positive analysis.

> Use only on links you are authorised to analyse. The tool never visits them, but you should not click them either.
