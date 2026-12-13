# 05 · Cloud Config Auditor

An **offline** audit of exported AWS configuration. You give it files; it reads them and reports risky settings. It **never contacts AWS, needs no credentials and no account**, so it is safe to run anywhere and easy to put in CI. It follows the style of the Docker checker from the third toolkit: rules with IDs, severities and a concrete fix.

## What it understands
| Input | How to export it | Rules |
|---|---|---|
| IAM identity policies, S3 bucket policies, role trust policies (anything with a `Statement`) | `aws iam get-policy-version ...`, `aws s3api get-bucket-policy ...`, `aws iam get-role ...` | IAM-001..007 |
| Security groups | `aws ec2 describe-security-groups > sg.json` | SG-001..003 |
| IAM credential report | see below | CR-001..005 |

It finds policies inside the usual CLI output shapes automatically (including the JSON-in-a-string form of `get-bucket-policy`).

| Rule | Severity | Finds |
|---|---|---|
| IAM-001 | critical | `Action: "*"` on `Resource: "*"` (full admin) |
| IAM-002 | high/medium | `*` on specific resources, or service-wide `iam:*` / `s3:*` |
| IAM-003 | medium | Write-capable actions on `Resource: "*"` (read-only actions are not flagged) |
| IAM-004 | critical/medium | `Principal: "*"` (public); medium if a `Condition` may restrict it |
| IAM-005 | high | `Allow` + `NotAction` |
| IAM-006 | high | Privilege-escalation actions (`iam:CreatePolicyVersion`, `iam:AttachUserPolicy`...) on `*` |
| IAM-007 | high | `iam:PassRole` on `*` |
| SG-001 | high/critical | SSH/RDP/Telnet/FTP/VNC (high) or SMB/databases/Redis/Docker API (critical) open to `0.0.0.0/0` or `::/0`, including inside a wider range |
| SG-002 | critical | All protocols or all ports open to the world |
| SG-003 | high | Very wide port ranges open to the world |
| CR-001 / 002 | critical | Root account has an active access key / no MFA |
| CR-003 | high | Console user without MFA |
| CR-004 | medium | Access key not rotated for more than 90 days |
| CR-005 | low | Active access key unused for more than 90 days |

`Deny` statements are ignored (they only reduce access), and a `least_privilege_policy.json` sample proves a well-scoped policy produces **zero** findings.

## Usage
```bash
python cloudaudit.py --demo                         # bundled samples (dates fixed to 2026-12-01 so output is stable)
python cloudaudit.py exports/ --min-severity high   # a whole folder of .json/.csv exports
python cloudaudit.py sg.json policy.json --json
python cloudaudit.py credential_report.csv --as-of 2026-12-01
```
Demo result: **19 findings: 7 critical, 6 high, 5 medium, 1 low.** Exit code is `1` when findings exist, `2` if files were unreadable.

### Getting the credential report
```bash
aws iam generate-credential-report
aws iam get-credential-report --query Content --output text | base64 --decode > credential_report.csv     # macOS/Linux
```
```powershell
$b64 = aws iam get-credential-report --query Content --output text
[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b64)) | Out-File -Encoding utf8 credential_report.csv   # Windows
```

## Limits (read before relying on it)
- It analyses each document in isolation. It does **not** evaluate the combined effect of SCPs, permission boundaries, session policies or resource policies, so "allowed here" may still be denied elsewhere.
- Deliberately a learning-and-CI tool. For production assessment use AWS IAM Access Analyzer, Prowler or ScoutSuite, which query the live account.
- Account IDs in the samples (`123456789012`) are AWS's documentation placeholder.

## Tests
```bash
python -m unittest discover -s tests -v     # 42 tests
```
Includes a test that patches `socket` to raise, proving the tool makes no network calls.

## Skills demonstrated
Cloud IAM and network security, least-privilege thinking, privilege-escalation paths, offline/CI-friendly design.

> Treat exported configuration as sensitive: it describes how your account is built.
