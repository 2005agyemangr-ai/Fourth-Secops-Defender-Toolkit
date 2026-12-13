# CI Security Tools

The automation that guards **this whole repository**. It carries over from the third toolkit and is applied here unchanged in spirit: every push runs all the projects' tests, scans for secrets, runs static analysis and a dependency audit, lints the CI workflows themselves, and a **security gate** turns it all into one pass/fail decision. The workflows live at the repo root in [`.github/workflows/`](../.github/workflows); this folder holds the original tooling and policy behind them.

| Piece | What it does |
|---|---|
| `tools/workflow_audit.py` | Lints GitHub Actions workflows: unpinned actions (WF-001), missing/broad `permissions` (WF-002/003), `pull_request_target` (WF-004), script injection (WF-005), `curl \| bash` (WF-006), checkout credentials (WF-007) |
| `tools/security_gate.py` | Reads Bandit, pip-audit and workflow-audit reports and applies `policy/security-policy.json`. **Fails closed**: a missing, corrupt or empty report is a failure, and it catches pip-audit silently auditing nothing when requirements are not pinned |
| `tools/run_local.py` | Runs the same pipeline on your machine (Windows, macOS, Linux) |
| `examples/` | Deliberately insecure code and workflow used to prove the gate really fails |

## Run it locally
```bash
python -m pip install -r requirements-dev.txt
python ci-security-tools/tools/run_local.py            # whole repo: gate should PASS
python ci-security-tools/tools/run_local.py --demo    # insecure examples: gate should FAIL (exit 1)
```
Expected for the real run: `SAST H=0 M=0 L=0`, `pip-audit 30 packages, 0 vulns`, `workflow_audit 0 findings` and `Security gate: PASSED`.

## Security choices
Every action is pinned to a **full commit SHA** (version in a comment) and kept current by Dependabot; the default token permission is `contents: read`; checkouts use `persist-credentials: false`; a weekly schedule re-scans even when no code changed; the pipeline audits its own tooling (`bandit`, `pip-audit`) as a dependency.

## Tests
```bash
cd ci-security-tools && python -m unittest discover -s tests -v     # 24 tests
```

## Limits
`workflow_audit.py` is a line-based heuristic, not a full YAML/expression parser. Bandit and CodeQL are static analysis, so expect false positives and misses. `gitleaks-action` is free for personal accounts; organisations need a vendor licence. Test files are excluded from the Bandit scan on purpose.
