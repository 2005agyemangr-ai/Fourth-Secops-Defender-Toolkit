#!/usr/bin/env python3
"""cloudaudit.py - offline audit of exported AWS configuration (IAM/S3/trust policies, security groups, credential report).

It only READS files you give it. It never calls AWS, needs no credentials and no account, so you can audit
`aws ... > file.json` exports on any machine. It recognises:

  * IAM identity policies, S3 bucket policies and role trust policies (anything with a "Statement")
  * `aws ec2 describe-security-groups` output
  * the IAM credential report CSV (`aws iam get-credential-report`)

Rule ids:  IAM-001..007 (policies)   SG-001..003 (security groups)   CR-001..005 (credential report)
"""
import argparse
import csv
import io
import json
import os
import re
import sys
from datetime import datetime, timezone

SEV = {"low": 0, "medium": 1, "high": 2, "critical": 3}
READ_PREFIXES = ("get", "list", "describe", "head")
HIGH_RISK_SERVICES = {"iam", "sts", "organizations"}
PRIVESC_ACTIONS = {
    "iam:createpolicyversion", "iam:setdefaultpolicyversion", "iam:attachuserpolicy", "iam:attachgrouppolicy",
    "iam:attachrolepolicy", "iam:putuserpolicy", "iam:putgrouppolicy", "iam:putrolepolicy", "iam:createaccesskey",
    "iam:createloginprofile", "iam:updateloginprofile", "iam:updateassumerolepolicy", "iam:addusertogroup",
}
SENSITIVE_PORTS = {  # port -> (name, severity)
    22: ("SSH", "high"), 3389: ("RDP", "high"), 23: ("Telnet", "high"), 21: ("FTP", "high"), 445: ("SMB", "critical"),
    3306: ("MySQL", "critical"), 5432: ("PostgreSQL", "critical"), 1433: ("SQL Server", "critical"), 1521: ("Oracle", "critical"),
    6379: ("Redis", "critical"), 27017: ("MongoDB", "critical"), 9200: ("Elasticsearch", "critical"), 11211: ("Memcached", "critical"),
    2375: ("Docker API", "critical"), 5900: ("VNC", "high"),
}
KEY_MAX_AGE_DAYS = 90


def finding(file, resource, rule, severity, message, fix):
    return {"file": file, "resource": resource, "rule": rule, "severity": severity, "message": message, "fix": fix}


def as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


# --------------------------------------------------------------- policies

def principal_is_public(principal):
    if principal == "*":
        return True
    if isinstance(principal, dict):
        return any(v == "*" or (isinstance(v, list) and "*" in v) for v in principal.values())
    return False


def audit_policy(doc, file="<policy>", label="policy"):
    out = []
    statements = as_list(doc.get("Statement"))
    for i, st in enumerate(statements):
        if not isinstance(st, dict) or str(st.get("Effect", "")).lower() != "allow":
            continue
        res = f"{label} / {st.get('Sid') or 'statement #' + str(i + 1)}"
        actions = [str(a) for a in as_list(st.get("Action"))]
        resources = [str(r) for r in as_list(st.get("Resource"))]
        has_cond = bool(st.get("Condition"))
        star_action = "*" in actions
        star_resource = "*" in resources

        if "Principal" in st and principal_is_public(st["Principal"]):
            if has_cond:
                out.append(finding(file, res, "IAM-004", "medium", "Principal is '*' but a Condition is present: the policy may be conditionally public",
                                   "Confirm the condition really limits access (for example aws:PrincipalOrgID or aws:SourceVpce)."))
            else:
                out.append(finding(file, res, "IAM-004", "critical", "Anyone on the internet is allowed (Principal '*') with no condition",
                                   "Name specific principals, or add a restrictive Condition. For S3, also enable Block Public Access."))
        if "NotAction" in st:
            out.append(finding(file, res, "IAM-005", "high", "Allow + NotAction grants everything EXCEPT the listed actions, including future ones",
                               "List the exact actions needed instead of excluding a few."))
        if star_action and star_resource and not has_cond:
            out.append(finding(file, res, "IAM-001", "critical", "Full administrator access: Action '*' on Resource '*'",
                               "Replace with the specific actions and resources this identity needs."))
        elif star_action:
            out.append(finding(file, res, "IAM-002", "high", "Wildcard action '*' allows every API call on the listed resources",
                               "Enumerate the required actions."))
        for a in actions:
            svc, _, name = a.lower().partition(":")
            if name == "*" and svc != "*":
                sev = "high" if svc in HIGH_RISK_SERVICES else "medium"
                out.append(finding(file, res, "IAM-002", sev, f"Service-wide wildcard '{a}' grants every {svc} action",
                                   "Enumerate the required actions."))
        if star_resource and not star_action:
            concrete = [a for a in actions if a != "*"]
            if any(not a.lower().split(":", 1)[-1].startswith(READ_PREFIXES) for a in concrete):
                out.append(finding(file, res, "IAM-003", "medium", "Write-capable actions apply to Resource '*' (every resource of that type)",
                                   "Scope Resource to specific ARNs."))
        escalators = sorted(a for a in actions if a.lower() in PRIVESC_ACTIONS)
        if escalators and star_resource and not has_cond:
            out.append(finding(file, res, "IAM-006", "high", f"Privilege-escalation capable actions on '*': {', '.join(escalators)}",
                               "Restrict to specific ARNs, add conditions, or remove; these let an identity grant itself more access."))
        if any(a.lower() == "iam:passrole" for a in actions) and star_resource:
            out.append(finding(file, res, "IAM-007", "high", "iam:PassRole on '*' lets the identity hand any role (including admin roles) to a service",
                               "Limit PassRole to the specific role ARNs and use iam:PassedToService conditions."))
    return out


def find_policies(data, label="policy", depth=0):
    """Locate policy documents inside common AWS CLI output shapes."""
    found = []
    if depth > 6:
        return found
    if isinstance(data, dict):
        if "Statement" in data:
            return [(label, data)]
        for k, v in data.items():
            if isinstance(v, str) and k in ("Policy", "PolicyDocument", "AssumeRolePolicyDocument") and v.strip().startswith(("{", "%7B")):
                try:
                    from urllib.parse import unquote
                    parsed = json.loads(unquote(v))
                except ValueError:
                    continue
                found += find_policies(parsed, f"{label}.{k}", depth + 1)
            else:
                found += find_policies(v, f"{label}.{k}" if label != "policy" else k, depth + 1)
    elif isinstance(data, list):
        for i, v in enumerate(data):
            found += find_policies(v, f"{label}[{i}]", depth + 1)
    return found


# -------------------------------------------------------- security groups

def audit_security_groups(data, file="<sg>"):
    out = []
    for sg in as_list(data.get("SecurityGroups")):
        gid = sg.get("GroupId", "sg-?")
        name = sg.get("GroupName", "")
        res = f"{gid} ({name})" if name else gid
        for rule in as_list(sg.get("IpPermissions")):
            world = [r.get("CidrIp") for r in as_list(rule.get("IpRanges")) if r.get("CidrIp") == "0.0.0.0/0"] + \
                    [r.get("CidrIpv6") for r in as_list(rule.get("Ipv6Ranges")) if r.get("CidrIpv6") == "::/0"]
            if not world:
                continue
            proto = str(rule.get("IpProtocol", ""))
            where = " and ".join(sorted(set(world)))
            if proto == "-1":
                out.append(finding(file, res, "SG-002", "critical", f"ALL protocols and ports are open to {where}",
                                   "Remove the rule; allow only the specific ports and source ranges required."))
                continue
            lo, hi = rule.get("FromPort"), rule.get("ToPort")
            if lo is None or hi is None:
                continue
            if lo <= 0 and hi >= 65535:
                out.append(finding(file, res, "SG-002", "critical", f"ALL {proto.upper()} ports (0-65535) are open to {where}",
                                   "Remove the rule; open only the ports you serve."))
                continue
            for port, (svc, sev) in SENSITIVE_PORTS.items():
                if lo <= port <= hi:
                    span = f" (inside open range {lo}-{hi})" if lo != hi else ""
                    out.append(finding(file, res, "SG-001", sev, f"{svc} (port {port}){span} is open to {where}",
                                       "Restrict the source to specific IPs/VPN/security groups, or use SSM Session Manager instead of exposing admin ports."))
            if hi - lo >= 1000 and not any(lo <= p <= hi for p in SENSITIVE_PORTS):
                out.append(finding(file, res, "SG-003", "high", f"Very wide port range {lo}-{hi} is open to {where}",
                                   "Narrow the range to the ports actually used."))
    return out


# ------------------------------------------------------- credential report

def parse_date(text):
    text = (text or "").strip()
    if not text or text.lower() in ("n/a", "no_information", "not_supported"):
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def truthy(v):
    return str(v).strip().lower() == "true"


def audit_credential_report(text, file="<credential-report>", as_of=None):
    as_of = as_of or datetime.now(timezone.utc)
    out = []
    rows = list(csv.DictReader(io.StringIO(text.lstrip("\ufeff"))))
    if not rows or "user" not in rows[0]:
        raise ValueError("not an IAM credential report (missing 'user' column)")
    for row in rows:
        user = row.get("user", "?")
        root = user == "<root_account>"
        res = "root account" if root else f"user {user}"
        if root:
            if truthy(row.get("access_key_1_active")) or truthy(row.get("access_key_2_active")):
                out.append(finding(file, res, "CR-001", "critical", "The root account has an ACTIVE access key",
                                   "Delete root access keys and use IAM roles/users instead."))
            if not truthy(row.get("mfa_active")):
                out.append(finding(file, res, "CR-002", "critical", "The root account has no MFA device", "Enable hardware or virtual MFA on the root account now."))
            continue
        if truthy(row.get("password_enabled")) and not truthy(row.get("mfa_active")):
            out.append(finding(file, res, "CR-003", "high", "Console password enabled but no MFA", "Require MFA for all console users."))
        for n in ("1", "2"):
            if not truthy(row.get(f"access_key_{n}_active")):
                continue
            rotated = parse_date(row.get(f"access_key_{n}_last_rotated"))
            used = parse_date(row.get(f"access_key_{n}_last_used_date"))
            if rotated and (as_of - rotated).days > KEY_MAX_AGE_DAYS:
                out.append(finding(file, res, "CR-004", "medium", f"Access key {n} has not been rotated for {(as_of - rotated).days} days (limit {KEY_MAX_AGE_DAYS})",
                                   "Rotate the key, or move to short-lived role credentials."))
            idle_since = used or rotated
            if idle_since and (as_of - idle_since).days > KEY_MAX_AGE_DAYS and (used is None or (as_of - used).days > KEY_MAX_AGE_DAYS):
                out.append(finding(file, res, "CR-005", "low", f"Access key {n} is active but unused for {(as_of - idle_since).days}+ days" + (" (never used)" if used is None else ""),
                                   "Deactivate and delete unused keys."))
    return out


# ------------------------------------------------------------------ driver

def detect_and_audit(path, as_of=None):
    with open(path, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    try:
        shown = os.path.relpath(path)
        norm = (shown if not shown.startswith("..") else path).replace(os.sep, "/")
    except ValueError:                      # different drive on Windows
        norm = path.replace(os.sep, "/")
    if path.lower().endswith(".csv"):
        return audit_credential_report(text, norm, as_of)
    data = json.loads(text)
    findings = []
    if isinstance(data, dict) and "SecurityGroups" in data:
        findings += audit_security_groups(data, norm)
    for label, doc in find_policies(data):
        findings += audit_policy(doc, norm, label)
    return findings


def iter_files(paths):
    for p in paths:
        if os.path.isdir(p):
            for root, _, names in os.walk(p):
                for n in sorted(names):
                    if n.lower().endswith((".json", ".csv")):
                        yield os.path.join(root, n)
        else:
            yield p


def make_console_safe():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass


def main(argv=None):
    make_console_safe()
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description="Offline audit of exported AWS config. Never contacts AWS.")
    ap.add_argument("paths", nargs="*", help="JSON/CSV export files or directories")
    ap.add_argument("--demo", action="store_true", help="audit the bundled samples (dates fixed to 2026-12-01)")
    ap.add_argument("--as-of", help="date used for key-age checks, YYYY-MM-DD (default: today)")
    ap.add_argument("--min-severity", choices=SEV, default="low")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    paths = list(args.paths)
    as_of = None
    if args.demo:
        paths.append(os.path.join(here, "samples"))
        args.as_of = args.as_of or "2026-12-01"
    if not paths:
        ap.error("give export file(s)/folder(s) or use --demo")
    if args.as_of:
        try:
            as_of = datetime.strptime(args.as_of, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        except ValueError:
            ap.error("--as-of must look like 2026-12-01")

    findings, problems = [], []
    for f in iter_files(paths):
        try:
            findings += detect_and_audit(f, as_of)
        except (OSError, ValueError) as e:
            problems.append(f"{f}: {e}")
    floor = SEV[args.min_severity]
    findings = [x for x in findings if SEV[x["severity"]] >= floor]
    findings.sort(key=lambda x: (-SEV[x["severity"]], x["file"], x["resource"], x["rule"]))

    if args.json:
        print(json.dumps({"count": len(findings), "findings": findings, "unreadable": problems}, indent=2))
    else:
        for x in findings:
            print(f"[{x['severity'].upper():8}] {x['rule']}  {x['file']}  ->  {x['resource']}\n           {x['message']}\n           fix: {x['fix']}")
        for p in problems:
            print(f"[skipped ] {p}", file=sys.stderr)
        by = {s: sum(1 for x in findings if x["severity"] == s) for s in ("critical", "high", "medium", "low")}
        print(f"\n{len(findings)} finding(s): {by['critical']} critical, {by['high']} high, {by['medium']} medium, {by['low']} low. (Offline: AWS was never contacted.)")
    return 1 if findings else (2 if problems else 0)


if __name__ == "__main__":
    sys.exit(main())
