#!/usr/bin/env python3
"""workflow_audit.py - lint GitHub Actions workflows for supply-chain and injection risks.

Dependency-free, line-based heuristics (no YAML parser needed). Checks:

  WF-001  action pinned to a mutable ref instead of a full commit SHA
  WF-002  no explicit `permissions:` (token defaults may be too broad)
  WF-003  `permissions: write-all`
  WF-004  `pull_request_target` trigger (runs with secrets on untrusted PRs)
  WF-005  untrusted `${{ github.event.* }}` data interpolated inside `run:` (script injection)
  WF-006  remote script piped straight into a shell (curl | bash)
  WF-007  actions/checkout leaves credentials in the workspace (no persist-credentials: false)

Suppress a deliberate exception with a trailing comment:   # audit:ignore WF-001
Exit code: 1 when findings at or above --min-severity exist.
"""
import argparse
import json
import os
import re
import sys

SEV_ORDER = {"low": 0, "medium": 1, "high": 2}
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
MUTABLE_BRANCHES = {"main", "master", "latest", "head", "develop"}
USES_RE = re.compile(r"^\s*-?\s*uses:\s*['\"]?([^'\"\s#]+)")
RUN_RE = re.compile(r"^(\s*)(?:-\s*)?run:\s*(.*)$")
INJECTION_RE = re.compile(
    r"\$\{\{\s*(?:github\.head_ref|github\.event\.(?:issue|pull_request|comment|review|"
    r"review_comment|head_commit|pages|commits|discussion)[\w.\[\]*-]*)\s*\}\}"
)
PIPE_SHELL_RE = re.compile(r"(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z)?sh\b")


def indent_of(line):
    return len(line) - len(line.lstrip(" "))


def ignored(line, rule):
    m = re.search(r"#\s*audit:ignore\s+([A-Z0-9,\- ]+)", line)
    return bool(m and rule in m.group(1))


def finding(path, lineno, rule, severity, message):
    return {"file": path, "line": lineno, "rule": rule, "severity": severity, "message": message}


def step_block(lines, i):
    """Lines belonging to the YAML list item that starts at/near line i."""
    start = i
    while start > 0 and not re.match(r"^\s*-\s", lines[start]):
        start -= 1
    base = indent_of(lines[start])
    end = start + 1
    while end < len(lines) and (not lines[end].strip() or indent_of(lines[end]) > base):
        end += 1
    return lines[start:end]


def run_blocks(lines):
    """Yield (lineno, text) for each run: command (inline or block scalar)."""
    i = 0
    while i < len(lines):
        m = RUN_RE.match(lines[i])
        if m:
            base, rest = len(m.group(1)), m.group(2).strip()
            if rest in ("|", ">", "|-", ">-", "|+", ">+"):
                j, body = i + 1, []
                while j < len(lines) and (not lines[j].strip() or indent_of(lines[j]) > base):
                    body.append((j + 1, lines[j]))
                    j += 1
                for no, text in body:
                    yield no, text
                i = j
                continue
            yield i + 1, rest
        i += 1


def audit_text(text, path="<workflow>"):
    lines = text.splitlines()
    out = []

    # WF-001 / WF-007: action references
    for i, line in enumerate(lines):
        m = USES_RE.match(line)
        if not m:
            continue
        ref = m.group(1)
        if ref.startswith("./") or ref.startswith("docker://"):
            continue
        action, _, version = ref.partition("@")
        if not SHA_RE.match(version) and not ignored(line, "WF-001"):
            sev = "high" if version.lower() in MUTABLE_BRANCHES or not version else "medium"
            out.append(finding(path, i + 1, "WF-001", sev,
                               f"'{action}' is pinned to '{version or 'nothing'}', not a full commit SHA"))
        if action.lower() == "actions/checkout" and not ignored(line, "WF-007"):
            block = "\n".join(step_block(lines, i))
            if not re.search(r"persist-credentials:\s*['\"]?false", block):
                out.append(finding(path, i + 1, "WF-007", "low",
                                   "actions/checkout keeps the token in .git/config; set persist-credentials: false"))

    # WF-002 / WF-003: permissions
    top_perm = next((i for i, l in enumerate(lines) if re.match(r"^permissions\s*:", l)), None)
    for i, line in enumerate(lines):
        if re.match(r"^\s*permissions\s*:\s*write-all\b", line) and not ignored(line, "WF-003"):
            out.append(finding(path, i + 1, "WF-003", "high", "permissions: write-all grants the token full write access"))
    if top_perm is None:
        jobs_idx = next((i for i, l in enumerate(lines) if re.match(r"^jobs\s*:", l)), None)
        missing = []
        if jobs_idx is not None:
            heads = [i for i in range(jobs_idx + 1, len(lines)) if re.match(r"^  [\w-]+\s*:\s*$", lines[i])]
            for n, h in enumerate(heads):
                end = heads[n + 1] if n + 1 < len(heads) else len(lines)
                if not any(re.match(r"^    permissions\s*:", l) for l in lines[h:end]):
                    missing.append(lines[h].strip().rstrip(":"))
        if jobs_idx is None or missing:
            out.append(finding(path, (jobs_idx or 0) + 1, "WF-002", "medium",
                               "No top-level 'permissions:' block"
                               + (f" and job(s) without their own: {', '.join(missing)}" if missing else "")
                               + "; add 'permissions: contents: read' and widen per job"))

    # WF-004: pull_request_target
    for i, line in enumerate(lines):
        if re.search(r"\bpull_request_target\b", line) and not line.lstrip().startswith("#") \
                and not ignored(line, "WF-004"):
            out.append(finding(path, i + 1, "WF-004", "high",
                               "pull_request_target runs with repo secrets on untrusted PR code; avoid or isolate carefully"))

    # WF-005 / WF-006: run blocks
    for no, text in run_blocks(lines):
        raw = lines[no - 1]
        if INJECTION_RE.search(text) and not ignored(raw, "WF-005"):
            out.append(finding(path, no, "WF-005", "high",
                               "Untrusted event data is interpolated into a shell command; pass it via an env: variable instead"))
        if PIPE_SHELL_RE.search(text) and not ignored(raw, "WF-006"):
            out.append(finding(path, no, "WF-006", "medium", "Remote script piped directly into a shell; download, verify a checksum, then run"))
    return out


def collect_files(paths):
    for p in paths:
        if os.path.isdir(p):
            for root, _, files in os.walk(p):
                for f in sorted(files):
                    if f.endswith((".yml", ".yaml")):
                        yield os.path.join(root, f)
        elif os.path.isfile(p):
            yield p


def _make_console_safe():
    """Never let an odd character crash printing (e.g. Windows cp1252 consoles)."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass


def main(argv=None):
    _make_console_safe()
    ap = argparse.ArgumentParser(description="Audit GitHub Actions workflows for risky patterns.")
    ap.add_argument("paths", nargs="*", default=[".github/workflows"])
    ap.add_argument("--min-severity", choices=SEV_ORDER, default="low", help="exit 1 at or above this level")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    findings = []
    for f in collect_files(args.paths):
        with open(f, encoding="utf-8", errors="replace") as fh:
            findings.extend(audit_text(fh.read(), f.replace(os.sep, "/")))
    findings.sort(key=lambda x: (-SEV_ORDER[x["severity"]], x["file"], x["line"]))

    if args.json:
        print(json.dumps({"count": len(findings), "findings": findings}, indent=2))
    elif findings:
        for f in findings:
            print(f"[{f['severity'].upper():6}] {f['file']}:{f['line']}  {f['rule']}  {f['message']}")
        print(f"\n{len(findings)} finding(s).", file=sys.stderr)
    else:
        print("No workflow issues found.")
    floor = SEV_ORDER[args.min_severity]
    return 1 if any(SEV_ORDER[f["severity"]] >= floor for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
