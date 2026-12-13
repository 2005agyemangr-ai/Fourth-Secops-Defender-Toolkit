import json, os, tempfile, unittest
from tools import security_gate as sg


def bandit(*sevs):
    return {"results": [{"issue_severity": s, "filename": "x.py", "line_number": i + 1,
                         "test_id": "B000", "issue_text": "demo"} for i, s in enumerate(sevs)]}


def write(d, name, data):
    p = os.path.join(d, name)
    with open(p, "w") as fh:
        json.dump(data, fh)
    return p


class GateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name
        self.policy = sg.DEFAULT_POLICY

    def tearDown(self):
        self.tmp.cleanup()

    def gate(self, **reports):
        return sg.run_gate(reports, self.policy)

    def test_clean_reports_pass(self):
        ok, _ = self.gate(bandit=write(self.d, "b.json", bandit("LOW")),
                          pip_audit=write(self.d, "p.json", {"dependencies": [{"name": "a", "version": "1", "vulns": []}]}),
                          workflow_audit=write(self.d, "w.json", {"findings": []}))
        self.assertTrue(ok)

    def test_high_bandit_finding_fails(self):
        ok, sections = self.gate(bandit=write(self.d, "b.json", bandit("HIGH")))
        self.assertFalse(ok)
        self.assertIn("HIGH", sections[0]["problems"][0])

    def test_medium_budget(self):
        self.assertTrue(self.gate(bandit=write(self.d, "b.json", bandit("MEDIUM", "MEDIUM", "MEDIUM")))[0])
        self.assertFalse(self.gate(bandit=write(self.d, "b2.json", bandit(*["MEDIUM"] * 4)))[0])

    def test_vulnerable_dependency_fails_for_dict_and_list_formats(self):
        dep = {"name": "bad", "version": "1.0", "vulns": [{"id": "PYSEC-1", "fix_versions": ["1.1"]}]}
        self.assertFalse(self.gate(pip_audit=write(self.d, "a.json", {"dependencies": [dep]}))[0])
        self.assertFalse(self.gate(pip_audit=write(self.d, "b.json", [dep]))[0])

    def test_workflow_findings_by_severity(self):
        low = {"findings": [{"severity": "low", "file": "f", "line": 1, "rule": "WF-007", "message": "m"}]}
        high = {"findings": [{"severity": "high", "file": "f", "line": 1, "rule": "WF-004", "message": "m"}]}
        self.assertTrue(self.gate(workflow_audit=write(self.d, "l.json", low))[0])
        self.assertFalse(self.gate(workflow_audit=write(self.d, "h.json", high))[0])

    def test_missing_report_fails_closed(self):
        ok, sections = self.gate(bandit=os.path.join(self.d, "nope.json"))
        self.assertFalse(ok)
        self.assertIn("could not read", sections[0]["problems"][0])

    def test_allow_missing_skips_but_no_reports_still_fails(self):
        ok, _ = sg.run_gate({"bandit": os.path.join(self.d, "nope.json")}, self.policy, allow_missing=True)
        self.assertFalse(ok)  # nothing evaluated -> fail closed

    def test_empty_pip_audit_despite_requirements_fails(self):
        req = os.path.join(self.d, "requirements.txt")
        open(req, "w").write("# comment\nsomepkg>=1.0\n")
        empty = write(self.d, "e.json", {"dependencies": [], "fixes": []})
        ok, sections = sg.run_gate({"pip_audit": empty}, self.policy, requirements=req)
        self.assertFalse(ok)
        self.assertIn("pin versions", sections[0]["problems"][0])
        # no requirements listed -> an empty audit is legitimate
        open(req, "w").write("# nothing here\n")
        self.assertTrue(sg.run_gate({"pip_audit": empty}, self.policy, requirements=req)[0])

    def test_corrupt_report_fails(self):
        p = os.path.join(self.d, "bad.json"); open(p, "w").write("{not json")
        self.assertFalse(self.gate(bandit=p)[0])

    def test_markdown_and_step_summary(self):
        ok, sections = self.gate(bandit=write(self.d, "b.json", bandit("HIGH")))
        md = sg.to_markdown(ok, sections)
        self.assertIn("FAILED", md)
        summary = os.path.join(self.d, "summary.md")
        os.environ["GITHUB_STEP_SUMMARY"] = summary
        try:
            code = sg.main(["--bandit", write(self.d, "b2.json", bandit()), "--policy", os.path.join(self.d, "none.json")])
        finally:
            del os.environ["GITHUB_STEP_SUMMARY"]
        self.assertEqual(code, 0)
        self.assertIn("PASSED", open(summary).read())


if __name__ == "__main__":
    unittest.main()
