import contextlib, io, json, os, socket, sys, tempfile, unittest
from datetime import datetime, timezone
from unittest import mock
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import cloudaudit as ca

SAMPLES = os.path.join(os.path.dirname(__file__), "..", "samples")
ASOF = datetime(2026, 12, 1, tzinfo=timezone.utc)


def pol(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


def allow(action="s3:GetObject", resource="arn:aws:s3:::b/*", **extra):
    st = {"Effect": "Allow", "Action": action, "Resource": resource}
    st.update(extra)
    return st


def rules(findings):
    return sorted(f["rule"] for f in findings)


def write(path, content):
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(content if isinstance(content, str) else json.dumps(content))


class PolicyTests(unittest.TestCase):
    def audit(self, *statements):
        return ca.audit_policy(pol(*statements))

    def test_full_admin_is_critical_and_only_iam001(self):
        f = self.audit(allow("*", "*"))
        self.assertEqual(rules(f), ["IAM-001"]); self.assertEqual(f[0]["severity"], "critical")

    def test_star_action_on_specific_resource_is_high(self):
        f = self.audit(allow("*", "arn:aws:s3:::only-this"))
        self.assertEqual((rules(f), f[0]["severity"]), (["IAM-002"], "high"))

    def test_admin_with_condition_is_not_called_full_admin(self):
        self.assertNotIn("IAM-001", rules(self.audit(allow("*", "*", Condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}}))))

    def test_service_wildcards(self):
        self.assertEqual([f["severity"] for f in self.audit(allow("iam:*", "arn:x"))], ["high"])
        self.assertEqual([f["severity"] for f in self.audit(allow("s3:*", "arn:x"))], ["medium"])
        self.assertEqual(self.audit(allow("s3:Get*", "arn:x")), [])          # prefix wildcard is not a service-wide wildcard

    def test_resource_star_only_flagged_for_write_capable_actions(self):
        self.assertEqual(self.audit(allow(["s3:GetObject", "s3:ListBucket", "ec2:DescribeInstances"], "*")), [])
        self.assertEqual(rules(self.audit(allow(["s3:GetObject", "s3:PutObject"], "*"))), ["IAM-003"])

    def test_privilege_escalation_and_passrole(self):
        f = self.audit(allow(["iam:CreatePolicyVersion", "iam:PassRole"], "*"))
        self.assertTrue({"IAM-006", "IAM-007"} <= set(rules(f)))
        self.assertEqual(self.audit(allow("iam:PassRole", "arn:aws:iam::1:role/app", Condition={"StringEquals": {"iam:PassedToService": "ecs-tasks.amazonaws.com"}})), [])

    def test_escalation_matching_is_case_insensitive(self):
        self.assertIn("IAM-006", rules(self.audit(allow("IAM:attachuserpolicy", "*"))))

    def test_notaction_allow_is_high(self):
        f = self.audit({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"})
        self.assertIn("IAM-005", rules(f))

    def test_deny_statements_are_ignored(self):
        self.assertEqual(self.audit({"Effect": "Deny", "Action": "*", "Resource": "*"}), [])

    def test_effect_case_and_single_statement_dict(self):
        doc = {"Statement": {"Effect": "allow", "Action": "*", "Resource": "*"}}
        self.assertEqual(rules(ca.audit_policy(doc)), ["IAM-001"])

    def test_public_principal(self):
        for principal in ("*", {"AWS": "*"}, {"AWS": ["arn:aws:iam::1:root", "*"]}):
            f = self.audit(allow(Principal=principal))
            self.assertEqual((rules(f), f[0]["severity"]), (["IAM-004"], "critical"), principal)
        f = self.audit(allow(Principal={"AWS": "*"}, Condition={"StringEquals": {"aws:PrincipalOrgID": "o-1"}}))
        self.assertEqual(f[0]["severity"], "medium")
        self.assertEqual(self.audit(allow(Principal={"AWS": "arn:aws:iam::123456789012:root"})), [])

    def test_least_privilege_sample_is_clean(self):
        with open(os.path.join(SAMPLES, "least_privilege_policy.json"), encoding="utf-8") as fh:
            self.assertEqual(ca.audit_policy(json.load(fh)), [])

    def test_missing_or_odd_fields_do_not_crash(self):
        self.assertEqual(ca.audit_policy({}), [])
        self.assertEqual(ca.audit_policy({"Statement": ["junk", 5, None]}), [])
        ca.audit_policy({"Statement": [{"Effect": "Allow"}]})


class DocumentDiscoveryTests(unittest.TestCase):
    def test_finds_policies_in_cli_output_shapes(self):
        doc = pol(allow("*", "*"))
        shapes = {
            "direct": doc,
            "get-policy-version": {"PolicyVersion": {"Document": doc, "VersionId": "v1"}},
            "role": {"Role": {"RoleName": "r", "AssumeRolePolicyDocument": doc}},
            "list": [{"x": 1}, {"PolicyDocument": doc}],
            "s3 string": {"Policy": json.dumps(doc)},
        }
        for name, data in shapes.items():
            self.assertEqual(len(ca.find_policies(data)), 1, name)

    def test_url_encoded_policy_strings_are_decoded(self):
        from urllib.parse import quote
        data = {"PolicyDocument": quote(json.dumps(pol(allow("*", "*"))))}
        self.assertEqual(len(ca.find_policies(data)), 1)

    def test_garbage_strings_are_skipped(self):
        self.assertEqual(ca.find_policies({"Policy": "{not json"}), [])

    def test_resource_names_identify_the_statement(self):
        f = ca.audit_policy(pol(dict(allow("*", "*"), Sid="Oops")), label="policy")
        self.assertIn("Oops", f[0]["resource"])


def sg(*perms, gid="sg-1", name="g"):
    return {"SecurityGroups": [{"GroupId": gid, "GroupName": name, "IpPermissions": list(perms)}]}


def perm(lo, hi, cidr="0.0.0.0/0", proto="tcp", v6=None):
    return {"IpProtocol": proto, "FromPort": lo, "ToPort": hi, "IpRanges": [{"CidrIp": cidr}], "Ipv6Ranges": [{"CidrIpv6": v6}] if v6 else []}


class SecurityGroupTests(unittest.TestCase):
    def test_world_open_sensitive_ports(self):
        for port, sev in ((22, "high"), (3389, "high"), (3306, "critical"), (6379, "critical"), (445, "critical")):
            f = ca.audit_security_groups(sg(perm(port, port)))
            self.assertEqual((rules(f), f[0]["severity"]), (["SG-001"], sev), port)

    def test_web_ports_to_world_are_fine(self):
        self.assertEqual(ca.audit_security_groups(sg(perm(80, 80), perm(443, 443))), [])

    def test_restricted_sources_are_fine(self):
        self.assertEqual(ca.audit_security_groups(sg(perm(22, 22, "203.0.113.0/24"), perm(3306, 3306, "10.0.0.0/16"))), [])

    def test_ipv6_world_is_detected(self):
        f = ca.audit_security_groups(sg({"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [], "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}))
        self.assertEqual(rules(f), ["SG-001"]); self.assertIn("::/0", f[0]["message"])

    def test_all_traffic_and_all_ports(self):
        self.assertEqual(rules(ca.audit_security_groups(sg({"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}))), ["SG-002"])
        self.assertEqual(rules(ca.audit_security_groups(sg(perm(0, 65535)))), ["SG-002"])

    def test_wide_range_without_sensitive_port(self):
        self.assertEqual(rules(ca.audit_security_groups(sg(perm(12000, 14000)))), ["SG-003"])

    def test_sensitive_port_inside_range_names_the_range(self):
        f = ca.audit_security_groups(sg(perm(9000, 9300)))
        self.assertIn("9200", f[0]["message"]); self.assertIn("9000-9300", f[0]["message"])

    def test_multiple_findings_per_group_and_missing_fields(self):
        self.assertEqual(len(ca.audit_security_groups(sg(perm(22, 22), perm(3306, 3306)))), 2)
        self.assertEqual(ca.audit_security_groups({}), [])
        ca.audit_security_groups(sg({"IpProtocol": "icmp", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}))


HEADER = ("user,arn,user_creation_time,password_enabled,password_last_used,password_last_changed,password_next_rotation,mfa_active,"
          "access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,access_key_1_last_used_region,access_key_1_last_used_service,"
          "access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date,access_key_2_last_used_region,access_key_2_last_used_service,"
          "cert_1_active,cert_2_active\n")


def row(user, pw="false", mfa="false", k1="false", k1_rot="N/A", k1_used="N/A", k2="false", k2_rot="N/A", k2_used="N/A"):
    return (f"{user},arn:aws:iam::1:user/{user},2024-01-01T00:00:00+00:00,{pw},N/A,N/A,N/A,{mfa},{k1},{k1_rot},{k1_used},N/A,N/A,"
            f"{k2},{k2_rot},{k2_used},N/A,N/A,false,false\n")


class CredentialReportTests(unittest.TestCase):
    def audit(self, *rows):
        return ca.audit_credential_report(HEADER + "".join(rows), as_of=ASOF)

    def test_root_findings(self):
        f = self.audit(row("<root_account>", pw="not_supported", mfa="false", k1="true", k1_rot="2024-01-01T00:00:00+00:00"))
        self.assertEqual(rules(f), ["CR-001", "CR-002"]); self.assertTrue(all(x["severity"] == "critical" for x in f))
        self.assertEqual(self.audit(row("<root_account>", mfa="true")), [])

    def test_console_user_without_mfa(self):
        self.assertEqual(rules(self.audit(row("a", pw="true", mfa="false"))), ["CR-003"])
        self.assertEqual(self.audit(row("a", pw="true", mfa="true")), [])
        self.assertEqual(self.audit(row("svc", pw="false", mfa="false")), [])       # programmatic-only user: no console risk

    def test_key_rotation_boundary(self):
        self.assertEqual(self.audit(row("a", k1="true", k1_rot="2026-09-02T00:00:00+00:00", k1_used="2026-11-30T00:00:00+00:00")), [])   # 90 days: ok
        f = self.audit(row("a", k1="true", k1_rot="2026-09-01T00:00:00+00:00", k1_used="2026-11-30T00:00:00+00:00"))                    # 91 days
        self.assertEqual(rules(f), ["CR-004"])

    def test_unused_key_and_second_key(self):
        f = self.audit(row("a", k1="true", k1_rot="2025-01-01T00:00:00+00:00", k2="true", k2_rot="2025-01-01T00:00:00+00:00"))
        self.assertEqual(rules(f), ["CR-004", "CR-004", "CR-005", "CR-005"])

    def test_inactive_keys_ignored_and_bad_dates_tolerated(self):
        self.assertEqual(self.audit(row("a", k1="false", k1_rot="2020-01-01T00:00:00+00:00")), [])
        self.assertEqual(self.audit(row("a", k1="true", k1_rot="not-a-date")), [])

    def test_bom_and_non_report_input(self):
        self.assertEqual(ca.audit_credential_report("\ufeff" + HEADER + row("a", pw="true"), as_of=ASOF)[0]["rule"], "CR-003")
        for bad in ("", "a,b\n1,2\n"):
            with self.assertRaises(ValueError):
                ca.audit_credential_report(bad)

    def test_date_parsing(self):
        self.assertIsNone(ca.parse_date("N/A")); self.assertIsNone(ca.parse_date("no_information"))
        self.assertEqual(ca.parse_date("2026-01-02T03:04:05+00:00").year, 2026)
        self.assertEqual(ca.parse_date("2026-01-02T03:04:05Z").tzinfo, timezone.utc)


class DriverAndCLITests(unittest.TestCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = ca.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_demo_findings_are_stable(self):
        code, out, _ = self.run_cli("--demo", "--json")
        data = json.loads(out)
        self.assertEqual((code, data["count"]), (1, 19))
        self.assertEqual(sorted({f["rule"] for f in data["findings"]}),
                         ["CR-001", "CR-002", "CR-003", "CR-004", "CR-005", "IAM-001", "IAM-002", "IAM-003", "IAM-004", "IAM-005", "IAM-006", "IAM-007", "SG-001", "SG-002"])

    def test_clean_policy_exits_zero(self):
        self.assertEqual(self.run_cli(os.path.join(SAMPLES, "least_privilege_policy.json"))[0], 0)

    def test_min_severity_filter(self):
        data = json.loads(self.run_cli("--demo", "--json", "--min-severity", "critical")[1])
        self.assertTrue(all(f["severity"] == "critical" for f in data["findings"])); self.assertEqual(data["count"], 7)

    def test_as_of_changes_key_age_results(self):
        recent = self.run_cli(os.path.join(SAMPLES, "credential_report.csv"), "--as-of", "2026-12-01", "--json")[1]
        later = self.run_cli(os.path.join(SAMPLES, "credential_report.csv"), "--as-of", "2027-06-01", "--json")[1]
        self.assertGreater(json.loads(later)["count"], json.loads(recent)["count"])
        with self.assertRaises(SystemExit):
            self.run_cli("--demo", "--as-of", "yesterday")

    def test_unreadable_files_are_reported_not_fatal(self):
        with tempfile.TemporaryDirectory() as d:
            bad, good = os.path.join(d, "bad.json"), os.path.join(d, "good.json")
            write(bad, "{broken"); write(good, pol(allow("*", "*")))
            code, out, err = self.run_cli(d, "--json")
            _, _, err_text = self.run_cli(d)
        self.assertEqual(code, 1); self.assertEqual(json.loads(out)["count"], 1); self.assertTrue(json.loads(out)["unreadable"])
        self.assertIn("skipped", err_text)       # in text mode the problem is reported on stderr

    def test_only_problems_gives_exit_2(self):
        with tempfile.TemporaryDirectory() as d:
            write(os.path.join(d, "bad.json"), "{broken")
            self.assertEqual(self.run_cli(d)[0], 2)

    def test_directory_scan_picks_only_json_and_csv(self):
        with tempfile.TemporaryDirectory() as d:
            write(os.path.join(d, "a.json"), pol(allow("*", "*"))); write(os.path.join(d, "notes.txt"), "ignore me")
            self.assertEqual([os.path.basename(p) for p in ca.iter_files([d])], ["a.json"])

    def test_no_arguments_is_an_error(self):
        with self.assertRaises(SystemExit):
            self.run_cli()

    def test_never_touches_the_network(self):
        boom = mock.Mock(side_effect=AssertionError("network access attempted"))
        with mock.patch.object(socket, "socket", boom), mock.patch.object(socket, "getaddrinfo", boom):
            self.run_cli("--demo")
        boom.assert_not_called()

    def test_unicode_in_policy_does_not_crash(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "u.json"); write(p, pol(dict(allow("*", "*"), Sid="\u6f22\u5b57\u2713")))
            self.assertEqual(self.run_cli(p)[0], 1)


if __name__ == "__main__":
    unittest.main()
