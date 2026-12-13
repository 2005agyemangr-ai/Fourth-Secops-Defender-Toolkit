import os, unittest
from tools import workflow_audit as wa

ROOT = os.path.join(os.path.dirname(__file__), "..")
SHA = "a" * 40

GOOD = f"""name: ok
on: [push]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SHA} # v7
        with:
          persist-credentials: false
      - run: echo hello
"""


def rules(text):
    return {f["rule"] for f in wa.audit_text(text)}


class WorkflowAuditTests(unittest.TestCase):
    def test_clean_workflow_has_no_findings(self):
        self.assertEqual(wa.audit_text(GOOD), [])

    def test_insecure_example_triggers_every_rule(self):
        with open(os.path.join(ROOT, "examples", "insecure-workflow.yml")) as fh:
            self.assertEqual(rules(fh.read()),
                             {"WF-001", "WF-003", "WF-004", "WF-005", "WF-006", "WF-007"})

    def test_own_workflows_pass_policy(self):
        self.assertEqual(wa.main([os.path.join(ROOT, "..", ".github", "workflows"), "--min-severity", "low"]), 0)

    def test_branch_pin_is_high_tag_pin_is_medium(self):
        f_branch = wa.audit_text(GOOD.replace(SHA, "main"))
        f_tag = wa.audit_text(GOOD.replace(SHA, "v4"))
        self.assertEqual([f["severity"] for f in f_branch if f["rule"] == "WF-001"], ["high"])
        self.assertEqual([f["severity"] for f in f_tag if f["rule"] == "WF-001"], ["medium"])

    def test_missing_permissions_flagged_unless_every_job_has_them(self):
        no_perm = GOOD.replace("permissions:\n  contents: read\n", "")
        self.assertIn("WF-002", rules(no_perm))
        per_job = no_perm.replace("    runs-on: ubuntu-latest", "    permissions:\n      contents: read\n    runs-on: ubuntu-latest")
        self.assertNotIn("WF-002", rules(per_job))

    def test_injection_only_flagged_inside_run_not_env(self):
        bad = GOOD + "      - run: echo \"${{ github.event.issue.title }}\"\n"
        safe = GOOD + "      - run: echo \"$TITLE\"\n        env:\n          TITLE: ${{ github.event.issue.title }}\n"
        self.assertIn("WF-005", rules(bad))
        self.assertNotIn("WF-005", rules(safe))

    def test_multiline_run_block_scanned(self):
        text = GOOD + "      - run: |\n          echo start\n          echo ${{ github.head_ref }}\n"
        self.assertIn("WF-005", rules(text))

    def test_ignore_comment_suppresses(self):
        text = GOOD.replace(SHA, "v4") + ""
        self.assertIn("WF-001", rules(text))
        suppressed = text.replace("@v4 # v7", "@v4 # audit:ignore WF-001")
        self.assertNotIn("WF-001", rules(suppressed))

    def test_local_and_docker_actions_not_flagged(self):
        text = GOOD + "      - uses: ./local-action\n      - uses: docker://alpine:3.20\n"
        self.assertNotIn("WF-001", rules(text))

    def test_exit_code_respects_min_severity(self):
        path = os.path.join(ROOT, "examples", "insecure-workflow.yml")
        self.assertEqual(wa.main([path]), 1)


if __name__ == "__main__":
    unittest.main()
