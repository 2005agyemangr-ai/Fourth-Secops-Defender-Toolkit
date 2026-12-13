#!/usr/bin/env python3
"""urlcheck.py - static phishing-URL triage. It NEVER connects to the URL.

Looks at the URL text only: obfuscated IP hosts, punycode/homograph tricks, `user@host` tricks,
brand impersonation and typosquatting, suspicious TLDs, shorteners and more. Produces a 0-100
risk score, a verdict and a defanged form that is safe to paste into tickets or chat.
"""
import argparse
import json
import re
import sys
import unicodedata
from urllib.parse import parse_qs, unquote, urlsplit

BRANDS = {
    "paypal": {"paypal.com"}, "microsoft": {"microsoft.com", "live.com", "office.com", "microsoftonline.com"},
    "apple": {"apple.com", "icloud.com"}, "amazon": {"amazon.com", "amazon.co.uk", "amazonaws.com"},
    "google": {"google.com", "gmail.com", "youtube.com"}, "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "fb.com"}, "instagram": {"instagram.com"}, "linkedin": {"linkedin.com"},
    "dropbox": {"dropbox.com"}, "docusign": {"docusign.com", "docusign.net"}, "dhl": {"dhl.com"},
    "fedex": {"fedex.com"}, "github": {"github.com", "githubusercontent.com"}, "whatsapp": {"whatsapp.com"},
    "mtn": {"mtn.com", "mtn.com.gh"}, "vodafone": {"vodafone.com", "vodafone.com.gh"},
}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at"}
RISKY_TLDS = {"top", "xyz", "click", "zip", "mov", "tk", "gq", "ml", "cf", "ga", "work", "support", "loan", "country",
              "icu", "monster", "rest", "cam", "buzz"}
TWO_PART_SUFFIXES = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.gh", "org.gh", "co.za", "com.au", "co.jp", "com.ng",
                     "co.ke", "com.br", "co.in", "com.cn", "com.tr"}
KEYWORDS = ("login", "signin", "log-in", "verify", "secure", "account", "update", "confirm", "banking", "wallet",
            "password", "billing", "suspend", "unlock", "recover", "validate")
LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
SAFE_SCHEMES = {"http", "https", "ftp"}


def defang(url):
    return re.sub(r"^http", "hxxp", url, flags=re.I).replace(".", "[.]")


def parse_ipv4_loose(host):
    """Decode IPv4 hosts written in obfuscated forms (decimal dword, hex, octal parts).
    Returns (dotted_quad, is_obfuscated) or None. Pure Python so it behaves the same on every OS."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4 or any(p == "" for p in parts):
        return None
    nums = []
    for p in parts:
        try:
            if re.fullmatch(r"0[xX][0-9a-fA-F]+", p):
                nums.append(int(p, 16))
            elif re.fullmatch(r"0[0-7]+", p):
                nums.append(int(p, 8))
            elif re.fullmatch(r"\d+", p):
                nums.append(int(p, 10))
            else:
                return None
        except ValueError:
            return None
    *head, last = nums
    if any(n > 255 for n in head) or last >= 256 ** (5 - len(nums)):
        return None
    value = 0
    for n in head:
        value = (value << 8) | n
    value = (value << (8 * (5 - len(nums)))) | last
    quad = ".".join(str((value >> s) & 255) for s in (24, 16, 8, 0))
    standard = len(parts) == 4 and all(re.fullmatch(r"(0|[1-9]\d{0,2})", p) for p in parts)
    return quad, not standard


def levenshtein(a, b):
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def registered_domain(host):
    labels = host.lower().strip(".").split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in TWO_PART_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:]) if len(labels) >= 2 else host.lower()


CONFUSABLES = {  # Cyrillic/Greek letters that render like Latin ones
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0445": "x", "\u0443": "y",
    "\u0456": "i", "\u0455": "s", "\u0458": "j", "\u04bb": "h", "\u0501": "d", "\u03bf": "o", "\u03bd": "v",
    "\u03c1": "p", "\u0131": "i",
}


def non_latin_letters(host):
    scripts = set()
    for ch in host:
        if ch.isalpha() and ord(ch) > 127:
            scripts.add(unicodedata.name(ch, "UNKNOWN").split(" ")[0])
    return scripts


def skeleton(text):
    """Collapse lookalike tricks (confusable letters, leetspeak, rn->m, vv->w) to plain letters."""
    text = "".join(CONFUSABLES.get(c, c) for c in text.lower())
    return text.translate(LEET).replace("rn", "m").replace("vv", "w")


def brand_in(text, brand):
    """Short brand names must be delimited (so 'mtn' does not match 'dummtnet'); long ones may be embedded."""
    if len(brand) >= 5:
        return brand in text
    return re.search(rf"(^|[.\-]){brand}($|[.\-])", text) is not None


def analyze(url):
    raw = url.strip()
    findings = []

    def flag(points, message):
        findings.append({"points": points, "message": message})

    has_scheme = re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw) is not None
    script_like = re.match(r"^(javascript|data|vbscript):", raw, re.I) is not None
    candidate = raw if has_scheme or script_like else "http://" + raw
    try:
        parts = urlsplit(candidate)
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return {"url": raw, "defanged": defang(raw), "host": "", "score": 60, "verdict": "likely phishing",
                "findings": [{"points": 60, "message": "URL is malformed and cannot be parsed safely"}]}
    scheme = parts.scheme.lower()

    if scheme not in SAFE_SCHEMES:
        flag(40, f"Unusual URL scheme '{scheme}:' (script/data URLs are used to run code or hide content)")

    if "@" in parts.netloc:
        flag(25, f"Credentials trick: everything before '@' is ignored; the real host is '{host}'")
        user = unquote(parts.username or "").lower()
        if "." in user:
            flag(20, f"The text before '@' ('{user}') is written like a domain to fake the real destination")
        if any(brand_in(skeleton(user), b) for b in BRANDS):
            flag(15, "A well-known brand name is placed before '@' to look trustworthy")

    ip = parse_ipv4_loose(host) if host else None
    if ip:
        quad, obf = ip
        flag(35 if obf else 25, f"Host is a raw IP address ({quad})" + (" written in an obfuscated form" if obf else ""))

    display_host = host
    if "xn--" in host:
        try:
            display_host = host.encode("ascii").decode("idna")
        except UnicodeError:
            display_host = host
        flag(25, f"Punycode host (possible lookalike): displays as '{display_host}'")
    scripts = non_latin_letters(display_host)
    if scripts and any(c.isascii() and c.isalpha() for c in display_host):
        flag(30, f"Mixed scripts in host ({', '.join(sorted(scripts))}): homograph attack pattern")

    reg = registered_domain(host) if host and not ip else ""
    tld = reg.rsplit(".", 1)[-1] if reg else ""
    impersonated = None
    if reg:
        if any(reg in legit for legit in BRANDS.values()):
            impersonated = "legit"
        else:
            shown = registered_domain(display_host)
            label = shown.split(".")[0]
            name = skeleton(label)
            labels_text = ".".join(display_host.split(".")[:-1])
            plain, skel = labels_text.replace("-", ""), skeleton(labels_text).replace("-", "")
            for brand in BRANDS:      # 1) a near-miss of the whole name: gooogle.com, paypall.com
                if len(brand) >= 5 and name != brand and levenshtein(name, brand) <= (1 if len(brand) <= 7 else 2) \
                        and len(name) <= len(brand) + 2:
                    flag(30, f"Typosquat of '{brand}': '{label}' is a near-miss of the real name")
                    impersonated = brand
                    break
            if impersonated is None:  # 2) brand embedded in a longer host name
                for brand in BRANDS:
                    if brand_in(labels_text, brand) or (len(brand) >= 5 and brand in plain):
                        flag(35, f"Impersonates '{brand}': the name appears in the host but the real domain is '{shown}'")
                        impersonated = brand
                        break
                    if brand_in(skel, brand):
                        flag(35, f"Lookalike of '{brand}': '{shown}' uses look-alike characters or spelling tricks")
                        impersonated = brand
                        break
    if impersonated is None and any(brand_in(unquote(parts.path).lower(), b) for b in BRANDS):
        flag(20 if ip else 15, "A brand name appears only in the URL path, not in the domain")

    if tld in RISKY_TLDS:
        flag(10, f"High-abuse TLD '.{tld}'")
    if reg in SHORTENERS:
        flag(15, "URL shortener hides the real destination")
    labels_before = len(host.split(".")) - len(reg.split(".")) if reg else 0
    if labels_before >= 3:
        flag(10, f"Many subdomains ({labels_before}) can push the real domain out of view")
    if host.replace("xn--", "").count("-") >= 3:
        flag(10, "Host contains many hyphens")
    if len(raw) > 100:
        flag(5, f"Very long URL ({len(raw)} characters)")
    if port not in (None, 80, 443):
        flag(5, f"Non-standard port {port}")
    if raw.count("%") >= 4 or re.search(r"%[0-9a-fA-F]{2}", parts.netloc):
        flag(10, "Heavy or host-level percent-encoding")

    kw_text = (host + unquote(parts.path)).lower()
    hits = sorted({k for k in KEYWORDS if k in kw_text})
    if len(hits) >= 2:
        flag(15, f"Credential-lure keywords: {', '.join(hits)}")
    elif hits:
        flag(5, f"Credential-lure keyword: {hits[0]}")
    if scheme == "http" and hits:
        flag(10, "Login-style URL without HTTPS")

    qs = {k.lower(): v for k, v in parse_qs(parts.query).items()}
    for key in ("url", "redirect", "redirect_uri", "next", "return", "dest", "goto", "continue"):
        if key in qs and any(v.lower().startswith(("http://", "https://", "//")) for v in qs[key]):
            flag(10, f"Redirect parameter '{key}' points to another site (open-redirect pattern)")
            break

    score = min(100, sum(f["points"] for f in findings))
    verdict = "likely phishing" if score >= 60 else "suspicious" if score >= 30 else "low risk"
    return {"url": raw, "defanged": defang(raw), "host": host, "score": score, "verdict": verdict,
            "findings": sorted(findings, key=lambda f: -f["points"])}


def read_urls(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        return [ln.strip() for ln in fh if ln.strip() and not ln.lstrip().startswith("#")]


def make_console_safe():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass


def main(argv=None):
    make_console_safe()
    ap = argparse.ArgumentParser(description="Static phishing-URL triage. Never connects to the URLs.")
    ap.add_argument("urls", nargs="*", help="one or more URLs")
    ap.add_argument("--file", help="text file with one URL per line (# comments allowed)")
    ap.add_argument("--demo", action="store_true", help="analyse the bundled sample list (samples/urls.txt)")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--quiet", action="store_true", help="only show suspicious and likely-phishing URLs")
    args = ap.parse_args(argv)

    urls = list(args.urls)
    if args.demo:
        import os
        args.file = os.path.join(os.path.dirname(os.path.abspath(__file__)), "samples", "urls.txt")
    if args.file:
        urls += read_urls(args.file)
    if not urls:
        ap.error("give at least one URL, --file FILE, or --demo")

    results = [analyze(u) for u in urls]
    shown = [r for r in results if not args.quiet or r["verdict"] != "low risk"]
    if args.json:
        print(json.dumps(shown, indent=2))
    else:
        for r in shown:
            print(f"[{r['verdict'].upper():15}] {r['score']:>3}  {r['defanged']}")
            for f in r["findings"]:
                print(f"      +{f['points']:<3} {f['message']}")
        counts = {v: sum(r["verdict"] == v for r in results) for v in ("likely phishing", "suspicious", "low risk")}
        print(f"\n{len(results)} URL(s): {counts['likely phishing']} likely phishing, "
              f"{counts['suspicious']} suspicious, {counts['low risk']} low risk. (No network requests were made.)")
    return 1 if any(r["verdict"] == "likely phishing" for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
