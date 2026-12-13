import contextlib, io, json, os, re, sys, tempfile, unittest
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import socdash as sd

SAMPLE = os.path.join(os.path.dirname(__file__), "..", "samples", "sample_alerts.json")
NOW = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)


def alert(**kw):
    a = {"rule_id": "R1", "name": "Test", "severity": "high", "time": "2026-11-27 10:00:00", "group": "1.1.1.1",
         "mitre": ["T1110.001"], "evidence_count": 3, "sample": "s"}
    a.update(kw)
    return a


def write(path, content):
    """Write text or JSON and CLOSE the file (open handles break temp-dir cleanup on Windows)."""
    with open(path, "w", encoding="utf-8") as fh:
        if isinstance(content, str):
            fh.write(content)
        else:
            json.dump(content, fh)


def norm(*raws):
    return [sd.normalize(r) for r in raws]


class LoadingTests(unittest.TestCase):
    def test_time_formats(self):
        self.assertEqual(sd.parse_time("2026-11-27 02:15:21"), datetime(2026, 11, 27, 2, 15, 21))
        self.assertEqual(sd.parse_time("2026-11-27T02:15:21"), datetime(2026, 11, 27, 2, 15, 21))
        self.assertEqual(sd.parse_time("2026-11-27T02:15:21Z"), datetime(2026, 11, 27, 2, 15, 21))
        self.assertEqual(sd.parse_time("2026-11-27T04:15:21+02:00"), datetime(2026, 11, 27, 2, 15, 21))
        for bad in ("", None, "yesterday", "27/11/2026"):
            self.assertIsNone(sd.parse_time(bad))

    def test_normalize_requires_core_fields_and_known_severity(self):
        self.assertIsNotNone(sd.normalize(alert()))
        for bad in ({}, alert(rule_id=""), alert(name=None), alert(severity="urgent"), "text", None, 5):
            self.assertIsNone(sd.normalize(bad))

    def test_normalize_is_forgiving_about_optional_fields(self):
        a = sd.normalize({"rule_id": "X", "name": "n", "severity": "HIGH", "mitre": "T1110", "evidence_count": "many"})
        self.assertEqual((a["severity"], a["mitre"], a["evidence"], a["group"], a["time"]), ("high", ["T1110"], 1, "unknown", None))

    def test_loads_detection_engine_shape_list_shape_and_counts_skipped(self):
        with tempfile.TemporaryDirectory() as d:
            p1, p2 = os.path.join(d, "a.json"), os.path.join(d, "b.json")
            write(p1, {"events_parsed": 9, "alert_count": 2, "alerts": [alert(), {"bogus": 1}]})
            write(p2, [alert(rule_id="R2")])
            alerts, skipped = sd.load_alerts([p1, p2])
        self.assertEqual((len(alerts), skipped), (2, 1))

    def test_wrong_json_shape_is_a_clear_error(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "x.json"); write(p, {"alerts": "nope"})
            with self.assertRaises(ValueError):
                sd.load_alerts([p])


class AnalysisTests(unittest.TestCase):
    def test_summary_counts(self):
        s = sd.summarize(norm(alert(), alert(severity="critical", group="2.2.2.2", mitre=["T1078"]), alert(severity="low", mitre=[])))
        self.assertEqual(s["total"], 3); self.assertEqual(s["by_severity"], {"critical": 1, "high": 1, "medium": 0, "low": 1})
        self.assertEqual(s["top_sources"][0], ("1.1.1.1", 2)); self.assertEqual(s["unique_sources"], 2)
        self.assertEqual(dict(s["tactics"])["Credential Access"], 1); self.assertEqual(dict(s["tactics"])["Unmapped"], 1)

    def test_technique_mapping(self):
        self.assertEqual(sd.technique_info("T1110.001"), ("Brute Force", "Credential Access"))
        self.assertEqual(sd.technique_info("T9999"), ("Unmapped technique", "Unmapped"))

    def test_hourly_buckets_fill_gaps(self):
        labels, counts, unit = sd.bucketize(norm(alert(time="2026-11-27 01:10:00"), alert(time="2026-11-27 01:50:00"), alert(time="2026-11-27 04:05:00")))
        self.assertEqual((unit, counts), ("hour", [2, 0, 0, 1])); self.assertEqual(len(labels), 4)

    def test_daily_and_weekly_buckets_for_long_spans(self):
        self.assertEqual(sd.bucketize(norm(alert(time="2026-11-01 00:00:00"), alert(time="2026-11-20 00:00:00")))[2], "day")
        self.assertEqual(sd.bucketize(norm(alert(time="2026-01-01 00:00:00"), alert(time="2026-11-20 00:00:00")))[2], "week")

    def test_no_timestamps(self):
        self.assertEqual(sd.bucketize(norm(alert(time=None))), ([], [], "none"))
        self.assertIn("no timestamps", sd.render(norm(alert(time=None)), now=NOW))


class ChartTests(unittest.TestCase):
    def test_charts_are_wellformed_xml(self):
        for svg in (sd.hbar_chart([("A & B", 3), ("<x>", 1)], "t"), sd.column_chart(["a", "b"], [1, 2], "t")):
            root = ET.fromstring(svg)
            self.assertTrue(root.tag.endswith("svg"))

    def test_empty_charts_degrade_gracefully(self):
        self.assertIn("No data", sd.hbar_chart([], "x")); self.assertIn("No timestamped", sd.column_chart([], [], "x"))

    def test_long_labels_truncated_and_zero_values_ok(self):
        self.assertIn("\u2026", sd.hbar_chart([("x" * 80, 0)], "t"))


HOSTILE = [
    alert(name="<script>alert('x')</script>", group='"><img src=x onerror=alert(1)>', sample="</code><svg onload=alert(1)>",
          rule_id="<b>R</b>", mitre=['T1110" onmouseover="alert(1)', "T1110.001"]),
]


class SecurityTests(unittest.TestCase):
    def page(self):
        return sd.render(norm(*HOSTILE), title="<i>t</i> & co", now=NOW)

    def test_hostile_values_are_escaped_everywhere(self):
        page = self.page()
        for raw in ("<script>alert", "<img src=x", "<svg onload", "<b>R</b>", "<i>t</i>", 'onmouseover="alert'):
            self.assertNotIn(raw, page, raw)
        self.assertIn("&lt;script&gt;alert", page); self.assertIn("&lt;img src=x onerror", page)

    def test_no_scripts_and_strict_csp(self):
        page = self.page()
        self.assertNotIn("<script", page.lower())
        self.assertIn("Content-Security-Policy", page); self.assertIn("default-src &#x27;none&#x27;", page)
        self.assertNotRegex(page, r"(?i)\son\w+\s*=\s*[\"']")      # no live inline event handlers

    def test_only_mitre_links_and_only_for_valid_ids(self):
        page = self.page()
        hrefs = re.findall(r'href="([^"]+)"', page)
        self.assertTrue(hrefs and all(h.startswith("https://attack.mitre.org/techniques/T") for h in hrefs))
        self.assertIn("techniques/T1110/001/", page)
        self.assertNotIn('href="https://attack.mitre.org/techniques/T1110&quot;', page)
        self.assertNotRegex(page, r'(?i)(src|action)\s*=\s*"https?://')   # nothing is ever fetched

    def test_unicode_content_roundtrips(self):
        page = sd.render(norm(alert(name="\u6f22\u5b57 \u2713 caf\u00e9")), now=NOW)
        self.assertIn("\u6f22\u5b57 \u2713 caf\u00e9", page)


class RenderTests(unittest.TestCase):
    def test_table_is_capped_and_sorted_by_severity(self):
        many = norm(*[alert(rule_id=f"R{i}", severity="low") for i in range(250)], alert(rule_id="TOP", severity="critical"))
        page = sd.render(many, now=NOW)
        self.assertIn("Showing the first 200 of 251", page)
        self.assertLess(page.index("TOP"), page.index("R0"))
        self.assertEqual(page.count('<span class="badge'), 200)

    def test_skipped_note_and_dark_mode_css(self):
        page = sd.render(norm(alert()), skipped=3, now=NOW)
        self.assertIn("3 malformed alert(s) were skipped", page); self.assertIn("prefers-color-scheme:dark", page)

    def test_sample_data_renders_with_expected_figures(self):
        alerts, skipped = sd.load_alerts([SAMPLE])
        s = sd.summarize(alerts)
        self.assertEqual((len(alerts), skipped, s["by_severity"]["critical"]), (29, 0, 2))
        page = sd.render(alerts, now=NOW)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page); self.assertNotIn("<script", page.lower())


class CLITests(unittest.TestCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = sd.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_demo_writes_dashboard(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "dash.html")
            code, stdout, _ = self.run_cli("--demo", "-o", out, "--title", "My SOC")
            with open(out, encoding="utf-8") as fh:
                content = fh.read()
        self.assertEqual(code, 0); self.assertIn("Wrote", stdout); self.assertIn("<title>My SOC</title>", content)

    def test_summary_json(self):
        with tempfile.TemporaryDirectory() as d:
            code, stdout, _ = self.run_cli("--demo", "-o", os.path.join(d, "x.html"), "--summary-json")
        self.assertEqual(json.loads(stdout[:stdout.rindex("}") + 1])["total"], 29)

    def test_errors_exit_2_with_message(self):
        code, _, err = self.run_cli("definitely-missing.json")
        self.assertEqual(code, 2); self.assertIn("error", err)
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "bad.json"); write(p, "{not json")
            self.assertEqual(self.run_cli(p, "-o", os.path.join(d, "o.html"))[0], 2)
            q = os.path.join(d, "none.json"); write(q, [{"x": 1}])
            code, _, err = self.run_cli(q, "-o", os.path.join(d, "o.html"))
            self.assertEqual(code, 2); self.assertIn("no valid alerts", err)

    def test_no_arguments_is_an_error(self):
        with self.assertRaises(SystemExit):
            self.run_cli()


def browser_available():
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            p.chromium.launch().close()
        return True
    except Exception:
        return False


@unittest.skipUnless(os.environ.get("SOCDASH_BROWSER_TESTS") == "1" and browser_available(),
                     "set SOCDASH_BROWSER_TESTS=1 and install playwright+chromium to run the real-browser XSS test")
class RealBrowserTest(unittest.TestCase):
    def test_hostile_alerts_execute_nothing_in_a_real_browser(self):
        from playwright.sync_api import sync_playwright
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "p.html")
            alerts, _ = sd.load_alerts([SAMPLE])
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(sd.render(alerts))
            with sync_playwright() as p:
                b = p.chromium.launch(); pg = b.new_page(); dialogs = []
                pg.on("dialog", lambda dlg: (dialogs.append(dlg.message), dlg.dismiss()))
                pg.goto("file://" + path.replace(os.sep, "/") if os.name != "nt" else "file:///" + path.replace(os.sep, "/"))
                pg.wait_for_timeout(300)
                self.assertEqual(dialogs, []); self.assertEqual(pg.evaluate("document.scripts.length"), 0)
                b.close()


if __name__ == "__main__":
    unittest.main()
