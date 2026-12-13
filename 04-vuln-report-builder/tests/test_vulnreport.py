import contextlib, csv, io, json, os, re, sys, tempfile, unittest
from datetime import datetime, timezone
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import vulnreport as vr

S = os.path.join(os.path.dirname(__file__), "..", "samples")
NOW = datetime(2026, 12, 1, 9, 30, tzinfo=timezone.utc)


def rec(host="10.0.0.5", port=22, service="ssh", banner=""):
    return {"host": host, "port": port, "service": service, "banner": banner}


def titles(findings):
    return [f["title"] for f in findings]


def write(path, content):
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(content if isinstance(content, str) else json.dumps(content))


class LoadingTests(unittest.TestCase):
    def test_normalize_keeps_only_valid_open_ports(self):
        self.assertEqual(vr.normalize({"host": "h", "port": "22", "state": "open", "service": "SSH"})["service"], "ssh")
        for bad in ({"host": "h", "port": 22, "state": "closed"}, {"host": "h", "port": 22, "state": "filtered"},
                    {"host": "", "port": 22}, {"host": "h", "port": "x"}, {"host": "h", "port": 0}, {"host": "h", "port": 70000}, None, "x"):
            self.assertIsNone(vr.normalize(bad), bad)

    def test_loads_portscan_object_list_and_csv(self):
        with tempfile.TemporaryDirectory() as d:
            j1, j2, c = (os.path.join(d, n) for n in ("a.json", "b.json", "c.csv"))
            write(j1, {"target": "x", "results": [rec()]}); write(j2, [rec(port=80, service="http")])
            write(c, "host,port,service,banner\n10.0.0.9,21,ftp,220 (vsFTPd 2.3.4)\n")
            self.assertEqual(len(vr.load_records(j1)), 1); self.assertEqual(len(vr.load_records(j2)), 1)
            self.assertEqual(vr.normalize(vr.load_records(c)[0])["port"], 21)

    def test_bad_shapes_raise(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "x.json"); write(p, {"results": "nope"})
            with self.assertRaises(ValueError):
                vr.load_records(p)
            write(p, "{broken")
            with self.assertRaises(ValueError):
                vr.load_records(p)

    def test_real_scanner_output_sample_is_accepted(self):
        recs = [vr.normalize(r) for r in vr.load_records(os.path.join(S, "portscan_localhost.json"))]
        self.assertEqual([r["service"] for r in recs], ["ftp", "ssh", "redis"])


class VersionTests(unittest.TestCase):
    def test_version_tuple_and_ordering(self):
        self.assertEqual(vr.version_tuple("9.6"), (9, 6)); self.assertLess(vr.version_tuple("7.2"), vr.version_tuple("7.7"))
        self.assertGreater(vr.version_tuple("9.10"), vr.version_tuple("9.8"))     # numeric, not string, comparison


class RuleTests(unittest.TestCase):
    def find(self, banner, service="ssh"):
        return vr.build_findings([rec(service=service, banner=banner)])

    def test_openssh_ranges(self):
        self.assertTrue(any("user enumeration" in t for t in titles(self.find("SSH-2.0-OpenSSH_7.2p2 Ubuntu"))))
        self.assertFalse(any("OpenSSH" in t for t in titles(self.find("SSH-2.0-OpenSSH_8.4p1"))))           # between the two ranges
        self.assertTrue(any("regreSSHion" in t for t in titles(self.find("SSH-2.0-OpenSSH_9.6p1"))))
        self.assertTrue(any("regreSSHion" in t for t in titles(self.find("SSH-2.0-OpenSSH_8.5"))))
        self.assertFalse(any("regreSSHion" in t for t in titles(self.find("SSH-2.0-OpenSSH_9.8p1"))))      # fixed release
        self.assertFalse(any("OpenSSH" in t for t in titles(self.find("SSH-2.0-OpenSSH_10.0"))))

    def test_vsftpd_only_exact_backdoored_version(self):
        self.assertTrue(any("backdoored" in t for t in titles(self.find("220 (vsFTPd 2.3.4)", "ftp"))))
        self.assertFalse(any("vsFTPd" in t for t in titles(self.find("220 (vsFTPd 3.0.5)", "ftp"))))

    def test_apache_and_proftpd_and_iis(self):
        self.assertTrue(any("2.4.49" in t for t in titles(self.find("Server: Apache/2.4.49 (Unix)", "http"))))
        self.assertTrue(any("2.4.50" in t for t in titles(self.find("Server: Apache/2.4.50", "http"))))
        self.assertFalse(any("Apache httpd" in t for t in titles(self.find("Server: Apache/2.4.62", "http"))))
        self.assertTrue(any("ProFTPD 1.3.5" in t for t in titles(self.find("220 ProFTPD 1.3.5 Server", "ftp"))))
        self.assertFalse(any("ProFTPD" in t for t in titles(self.find("220 ProFTPD 1.3.5a Server", "ftp"))))
        self.assertTrue(any("IIS 6.0" in t for t in titles(self.find("Server: Microsoft-IIS/6.0", "http"))))

    def test_banner_findings_are_labelled_unverified(self):
        f = [x for x in self.find("220 (vsFTPd 2.3.4)", "ftp") if x["kind"] == "banner-match"][0]
        self.assertIn("unverified", f["confidence"].lower()); self.assertEqual(f["references"], ["CVE-2011-2523"])

    def test_exposure_findings_say_they_are_not_proof(self):
        f = self.find("", "telnet")[0]
        self.assertEqual(f["kind"], "exposure"); self.assertIn("does not prove", f["confidence"])

    def test_every_known_service_has_complete_guidance(self):
        for name, (title, sev, why, fix, refs) in vr.EXPOSURES.items():
            self.assertIn(sev, vr.SEV_ORDER, name); self.assertTrue(title and why and fix, name)
        self.assertEqual(vr.build_findings([rec(service="mystery")])[0]["severity"], "info")

    def test_redis_authentication_nuance(self):
        self.assertEqual(self.find("-NOAUTH Authentication required.", "redis")[0]["severity"], "medium")
        self.assertEqual(self.find("+PONG", "redis")[0]["severity"], "critical")
        self.assertEqual(self.find("", "redis")[0]["severity"], "high")


class ScoringTests(unittest.TestCase):
    def test_base_scores_and_scope_modifier(self):
        internal = vr.build_findings([rec(service="rdp", port=3389)])[0]["score"]
        external = vr.build_findings([rec(service="rdp", port=3389)], "external")[0]["score"]
        self.assertEqual((internal, external), (7.0, 8.0))

    def test_score_capped_at_ten(self):
        self.assertEqual(vr.build_findings([rec(service="docker-api", port=2375)], "external")[0]["score"], 10.0)
        self.assertLessEqual(max(f["score"] for f in vr.build_findings([rec(service="ftp", port=21, banner="220 (vsFTPd 2.3.4)")], "external")), 10.0)

    def test_sorted_by_priority_with_sequential_ids(self):
        fs = vr.build_findings([rec(service="http", port=80), rec(service="docker-api", port=2375), rec(service="ftp", port=21)])
        self.assertEqual([f["score"] for f in fs], sorted((f["score"] for f in fs), reverse=True))
        self.assertEqual([f["id"] for f in fs], ["VR-001", "VR-002", "VR-003"])

    def test_banner_match_outranks_plain_exposure_of_same_severity(self):
        f = vr.build_findings([rec(service="ssh", banner="SSH-2.0-OpenSSH_9.6p1")])
        self.assertEqual(f[0]["kind"], "banner-match")


class SummaryTests(unittest.TestCase):
    def test_counts_hosts_and_checklist(self):
        recs = [rec("a", 23, "telnet"), rec("a", 80, "http"), rec("b", 22, "ssh")]
        fs = vr.build_findings(recs); s = vr.summarize(fs, recs)
        self.assertEqual(s["open_ports"], 3); self.assertEqual(s["counts"]["high"], 1)
        self.assertEqual(list(s["hosts"])[0], "a"); self.assertEqual(s["hosts"]["a"]["worst"], "high")
        self.assertEqual(s["hosts"]["b"]["worst"], "low")
        self.assertEqual(s["checklist"][0]["targets"], ["a:23"])

    def test_checklist_groups_identical_actions(self):
        recs = [rec("a", 3306, "mysql"), rec("b", 3306, "mysql")]
        s = vr.summarize(vr.build_findings(recs), recs)
        self.assertEqual(len(s["checklist"]), 1); self.assertEqual(s["checklist"][0]["targets"], ["a:3306", "b:3306"])


class RenderTests(unittest.TestCase):
    def reports(self, recs, scope="internal"):
        fs = vr.build_findings(recs, scope); s = vr.summarize(fs, recs)
        return (vr.render_markdown("T", fs, s, scope, "me", NOW), vr.render_html("T", fs, s, scope, "me", NOW), fs)

    def test_markdown_has_all_sections_and_disclaimer(self):
        md = self.reports([rec("a", 23, "telnet")])[0]
        for section in ("## Executive summary", "## Hosts", "## Findings", "## Details", "## Remediation checklist", "## Method and limits"):
            self.assertIn(section, md)
        self.assertIn("not a CVSS score", md); self.assertIn("- [ ]", md)

    def test_empty_scan_produces_a_valid_report_not_a_crash(self):
        md, html_, fs = self.reports([])
        self.assertEqual(fs, []); self.assertIn("nothing to report", md); self.assertIn("No open ports", html_)
        self.assertNotIn("## Findings", md)

    def test_hostile_banner_is_neutralised_in_html_and_markdown(self):
        hostile = '<script>alert(1)</script> | **x** `y`'
        md, html_, _ = self.reports([rec(service="ftp", port=21, banner=hostile), rec(host='<img src=x onerror=alert(1)>', port=80, service="http")])
        self.assertNotIn("<script>", html_); self.assertNotIn("<img src=x", html_)
        self.assertIn("&lt;script&gt;", html_); self.assertNotIn("<script>", md)
        self.assertNotRegex(html_, r"(?i)\son\w+\s*=\s*[\"']")

    def test_html_has_csp_and_no_scripts_or_external_requests(self):
        html_ = self.reports([rec("a", 23, "telnet")])[1]
        self.assertIn("Content-Security-Policy", html_); self.assertNotIn("<script", html_.lower())
        self.assertNotRegex(html_, r'(?i)(src|href)\s*=\s*"https?://')

    def test_markdown_table_cells_cannot_break_out(self):
        md = self.reports([rec(host="a|b", port=21, service="ftp", banner="x|y")])[0]
        self.assertIn("a\\|b", md)


class CLITests(unittest.TestCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = vr.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_demo_markdown_html_and_json(self):
        code, out, _ = self.run_cli("--demo")
        self.assertEqual(code, 0); self.assertIn("vsFTPd 2.3.4", out)
        self.assertIn("<!doctype html>", self.run_cli("--demo", "--format", "html")[1])
        data = json.loads(self.run_cli("--demo", "--format", "json")[1])
        self.assertEqual(len(data["findings"]), 15); self.assertIn("disclaimer", data)

    def test_output_file_and_title(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "r.md")
            code, out, _ = self.run_cli("--demo", "-o", p, "--title", "Lab Report", "--assessor", "Kofi")
            with open(p, encoding="utf-8") as fh:
                content = fh.read()
        self.assertIn("Wrote", out); self.assertIn("# Lab Report", content); self.assertIn("prepared by: Kofi", content)

    def test_fail_on_threshold(self):
        self.assertEqual(self.run_cli("--demo", "--fail-on", "critical")[0], 1)
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "s.json"); write(p, [rec(service="http", port=80)])
            self.assertEqual(self.run_cli(p, "--fail-on", "high")[0], 0)

    def test_duplicates_across_inputs_are_merged(self):
        with tempfile.TemporaryDirectory() as d:
            a, b = os.path.join(d, "a.json"), os.path.join(d, "b.json")
            write(a, [rec()]); write(b, [rec()])
            data = json.loads(self.run_cli(a, b, "--format", "json")[1])
        self.assertEqual(data["summary"]["open_ports"], 1)

    def test_errors(self):
        self.assertEqual(self.run_cli("missing-file.json")[0], 2)
        with self.assertRaises(SystemExit):
            self.run_cli()

    def test_unicode_in_banner_does_not_crash(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "u.json"); write(p, [rec(banner="\u6f22\u5b57 \u2713")])
            self.assertEqual(self.run_cli(p)[0], 0)


if __name__ == "__main__":
    unittest.main()
