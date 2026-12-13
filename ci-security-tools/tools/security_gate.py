#!/usr/bin/env python3
"""security_gate.py - one pass/fail decision from several scanner reports.

Reads JSON reports from Bandit (SAST), pip-audit (dependencies) and workflow_audit
(CI hardening), applies a policy file, prints a Markdown summary (also appended to
$GITHUB_STEP_SUMMARY when running in Actions) and exits non-zero on violations.

Fails closed: a missing or unreadable report counts as a failure unless --allow-missing.
"""
import argparse
import json
import os
import sys

DEFAULT_POLICY = {
    "bandit": {"fail_on_severity": ["HIGH"], "max_medium": 3},
    "pip_audit": {"max_vulnerabilities": 0},
    "workflow_audit": {"fail_on_severity": ["high", "medium"]},
}


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def eval_bandit(report, policy):
    results = report.get("results", [])
    by = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for r in results:
        by[r.get("issue_severity", "LOW").upper()] = by.get(r.get("issue_severity", "LOW").upper(), 0) + 1
    problems = []
    for sev in policy.get("fail_on_severity", ["HIGH"]):
        if by.get(sev.upper(), 0):
            problems.append(f"{by[sev.upper()]} {sev.upper()}-severity issue(s)")
    max_med = policy.get("max_medium")
    if max_med is not None and by["MEDIUM"] > max_med and "MEDIUM" not in [s.upper() for s in policy.get("fail_on_severity", [])]:
        problems.append(f"{by['MEDIUM']} MEDIUM issues exceed allowed {max_med}")
    details = [f"`{r['filename']}:{r['line_number']}` {r['test_id']} {r['issue_text']}"
               for r in results if r.get("issue_severity", "").upper() in ("HIGH", "MEDIUM")]
    return {"name": "SAST (Bandit)", "summary": f"H={by['HIGH']} M={by['MEDIUM']} L={by['LOW']}",
            "problems": problems, "details": details}


def eval_pip_audit(report, policy):
    deps = report.get("dependencies", []) if isinstance(report, dict) else report
    vulns = [(d.get("name"), d.get("version"), v) for d in deps for v in d.get("vulns", [])]
    limit = policy.get("max_vulnerabilities", 0)
    problems = [f"{len(vulns)} vulnerable dependency finding(s), allowed {limit}"] if len(vulns) > limit else []
    details = [f"`{n}=={ver}` {v.get('id')} (fix: {', '.join(v.get('fix_versions', [])) or 'none yet'})" for n, ver, v in vulns]
    return {"name": "Dependencies (pip-audit)", "summary": f"{len(deps)} packages, {len(vulns)} vuln(s)",
            "problems": problems, "details": details}


def eval_workflow_audit(report, policy):
    findings = report.get("findings", [])
    bad = {s.lower() for s in policy.get("fail_on_severity", ["high"])}
    hit = [f for f in findings if f["severity"].lower() in bad]
    problems = [f"{len(hit)} workflow finding(s) at severity {'/'.join(sorted(bad))}"] if hit else []
    details = [f"`{f['file']}:{f['line']}` {f['rule']} {f['message']}" for f in findings]
    return {"name": "CI hardening (workflow_audit)", "summary": f"{len(findings)} finding(s)",
            "problems": problems, "details": details}


EVALUATORS = {"bandit": eval_bandit, "pip_audit": eval_pip_audit, "workflow_audit": eval_workflow_audit}


def count_requirements(path):
    """Number of real requirement lines (ignores comments, blanks and pip options)."""
    try:
        with open(path, encoding="utf-8") as fh:
            return sum(1 for l in fh if l.strip() and not l.lstrip().startswith(("#", "-")))
    except OSError:
        return 0


def run_gate(report_paths, policy, allow_missing=False, requirements=None):
    sections = []
    for key, path in report_paths.items():
        if path is None:
            continue
        try:
            data = load_json(path)
        except (OSError, ValueError) as e:
            if allow_missing and isinstance(e, OSError):
                continue
            sections.append({"name": key, "summary": "report unavailable",
                             "problems": [f"could not read {path}: {e}"], "details": []})
            continue
        section = EVALUATORS[key](data, policy.get(key, DEFAULT_POLICY[key]))
        if key == "pip_audit" and requirements:
            listed = count_requirements(requirements)
            audited = len(data.get("dependencies", []) if isinstance(data, dict) else data)
            if listed and audited == 0:
                section["problems"].append(
                    f"pip-audit checked 0 packages although {requirements} lists {listed}: "
                    "pin versions with '==' or the scan is silently empty")
        sections.append(section)
    passed = all(not s["problems"] for s in sections) and bool(sections)
    return passed, sections


def to_markdown(passed, sections):
    out = [f"## Security gate: {'PASSED' if passed else 'FAILED'}", "",
           "| Check | Result | Status |", "|---|---|---|"]
    for s in sections:
        out.append(f"| {s['name']} | {s['summary']} | {'FAIL' if s['problems'] else 'OK'} |")
    for s in sections:
        if s["problems"]:
            out += ["", f"### {s['name']}"] + [f"- **Violation:** {p}" for p in s["problems"]]
            out += [f"  - {d}" for d in s["details"][:15]]
    if not sections:
        out += ["", "No reports were supplied, so the gate fails closed."]
    return "\n".join(out) + "\n"


def _make_console_safe():
    """Never let an odd character crash printing (e.g. Windows cp1252 consoles)."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass


def main(argv=None):
    _make_console_safe()
    ap = argparse.ArgumentParser(description="Apply a security policy to scanner reports.")
    ap.add_argument("--bandit")
    ap.add_argument("--pip-audit", dest="pip_audit")
    ap.add_argument("--workflow-audit", dest="workflow_audit")
    ap.add_argument("--requirements", help="requirements file; fail if pip-audit audited nothing despite it listing packages")
    ap.add_argument("--policy", default="policy/security-policy.json")
    ap.add_argument("--allow-missing", action="store_true", help="skip reports that do not exist instead of failing")
    args = ap.parse_args(argv)

    policy = DEFAULT_POLICY
    if os.path.exists(args.policy):
        policy = {**DEFAULT_POLICY, **load_json(args.policy)}
    passed, sections = run_gate(
        {"bandit": args.bandit, "pip_audit": args.pip_audit, "workflow_audit": args.workflow_audit},
        policy, args.allow_missing, args.requirements)
    md = to_markdown(passed, sections)
    print(md)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(md)
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
