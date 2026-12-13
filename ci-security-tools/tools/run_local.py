#!/usr/bin/env python3
"""run_local.py - run the toolkit's security pipeline on your own machine (Windows/macOS/Linux).

    python ci-security-tools/tools/run_local.py          # scan the whole toolkit
    python ci-security-tools/tools/run_local.py --demo   # scan the deliberately insecure examples (gate must FAIL)

Requires:  pip install -r requirements-dev.txt     (pip-audit needs internet access)
"""
import argparse
import os
import subprocess  # nosec B404
import sys

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(PROJECT)
POLICY = os.path.join(PROJECT, "policy", "security-policy.json")
TOOLS = os.path.join(PROJECT, "tools")


def scan_targets():
    """Explicit list of the Python files to analyse (skips tests, demos, caches).
    Built with os.walk so it behaves the same on Windows, where path globs with '/' would not match."""
    skip = {"tests", "examples", "reports", "__pycache__", ".git", ".venv", "venv"}
    files = []
    for root, dirs, names in os.walk(REPO):
        dirs[:] = sorted(d for d in dirs if d not in skip)
        files += [os.path.relpath(os.path.join(root, n), REPO) for n in sorted(names) if n.endswith(".py")]
    return files


def missing_tools(need_pip_audit):
    import importlib.util
    needed = ["bandit"] + (["pip_audit"] if need_pip_audit else [])
    return [m for m in needed if importlib.util.find_spec(m) is None]


def run(cmd, **kw):
    # Fixed argv lists only, never a shell: the nosec marker below is deliberate.
    return subprocess.run(cmd, cwd=REPO, **kw)  # nosec B603


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--demo", action="store_true", help="scan the insecure examples instead of the real code")
    ap.add_argument("--skip-deps", action="store_true", help="skip pip-audit (offline)")
    args = ap.parse_args(argv)

    gone = missing_tools(need_pip_audit=not args.skip_deps and not args.demo)
    if gone:
        print(f"Missing: {', '.join(gone)}.  Install with:  python -m pip install -r requirements-dev.txt", file=sys.stderr)
        return 2
    os.makedirs(os.path.join(REPO, "reports"), exist_ok=True)
    demo_dir = os.path.join(PROJECT, "examples")
    if args.demo:
        bandit = [sys.executable, "-m", "bandit", "-r", os.path.relpath(demo_dir, REPO)]
        wf_target = os.path.join(demo_dir, "insecure-workflow.yml")
    else:
        bandit = [sys.executable, "-m", "bandit"] + scan_targets()
        wf_target = os.path.join(REPO, ".github", "workflows")

    print(">> SAST: bandit")
    run(bandit + ["-f", "json", "-o", "reports/bandit.json", "-q"])
    print(">> CI hardening: workflow_audit")
    with open(os.path.join(REPO, "reports", "workflow-audit.json"), "w") as fh:
        run([sys.executable, os.path.join(TOOLS, "workflow_audit.py"), wf_target, "--json"], stdout=fh)

    gate = [sys.executable, os.path.join(TOOLS, "security_gate.py"), "--policy", POLICY,
            "--bandit", "reports/bandit.json", "--workflow-audit", "reports/workflow-audit.json"]
    if not args.skip_deps and not args.demo:
        print(">> Dependencies: pip-audit")
        run([sys.executable, "-m", "pip_audit", "-r", "requirements-dev.txt", "-f", "json", "-o", "reports/pip-audit.json"])
        gate += ["--pip-audit", "reports/pip-audit.json", "--requirements", "requirements-dev.txt"]
    print(">> Gate")
    return run(gate).returncode


if __name__ == "__main__":
    sys.exit(main())
