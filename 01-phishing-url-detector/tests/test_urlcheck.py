import io, contextlib, json, os, socket, sys, tempfile, unittest
from unittest import mock
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import urlcheck as uc

SAMPLES = os.path.join(os.path.dirname(__file__), "..", "samples", "urls.txt")


def msgs(url):
    return " | ".join(f["message"] for f in uc.analyze(url)["findings"])


class HelperTests(unittest.TestCase):
    def test_defang(self):
        self.assertEqual(uc.defang("https://a.example/x"), "hxxps://a[.]example/x")

    def test_ip_forms(self):
        self.assertEqual(uc.parse_ipv4_loose("192.168.1.1"), ("192.168.1.1", False))
        self.assertEqual(uc.parse_ipv4_loose("3232235777"), ("192.168.1.1", True))      # decimal dword
        self.assertEqual(uc.parse_ipv4_loose("0xC0A80101"), ("192.168.1.1", True))      # hex
        self.assertEqual(uc.parse_ipv4_loose("0300.0250.0.1"), ("192.168.0.1", True))   # octal parts
        self.assertEqual(uc.parse_ipv4_loose("192.168.257"), ("192.168.1.1", True))     # 3-part form
        for bad in ("example.com", "999.1.1.1", "1..2", "", "1.2.3.4.5", "4294967296"):
            self.assertIsNone(uc.parse_ipv4_loose(bad), bad)

    def test_levenshtein_and_registered_domain(self):
        self.assertEqual(uc.levenshtein("paypal", "paypall"), 1)
        self.assertEqual(uc.levenshtein("kitten", "sitting"), 3)
        self.assertEqual(uc.registered_domain("a.b.example.com"), "example.com")
        self.assertEqual(uc.registered_domain("shop.example.co.uk"), "example.co.uk")
        self.assertEqual(uc.registered_domain("www.mtn.com.gh"), "mtn.com.gh")

    def test_skeleton_collapses_tricks(self):
        self.assertEqual(uc.skeleton("paypa1"), "paypal")
        self.assertEqual(uc.skeleton("rnicrosoft"), "microsoft")
        self.assertEqual(uc.skeleton("p\u0430ypal"), "paypal")   # Cyrillic a


class DetectionTests(unittest.TestCase):
    def test_userinfo_trick_with_brand(self):
        r = uc.analyze("https://paypal.com@evil.example/login")
        self.assertEqual(r["verdict"], "likely phishing"); self.assertEqual(r["host"], "evil.example")
        self.assertIn("written like a domain", msgs("https://paypal.com@evil.example/"))

    def test_raw_and_obfuscated_ip(self):
        self.assertIn("raw IP", msgs("http://192.0.2.1/x"))
        self.assertIn("obfuscated", msgs("http://3221225985/x"))

    def test_punycode_and_mixed_script_lookalike(self):
        m = msgs("https://xn--pple-43d.com/")
        self.assertIn("Punycode", m); self.assertIn("Mixed scripts", m); self.assertIn("'apple'", m)
        self.assertIn("Mixed scripts", msgs("https://p\u0430ypal.com/"))

    def test_brand_impersonation_and_lookalike_spelling(self):
        self.assertIn("Impersonates 'paypal'", msgs("http://paypal-secure.example.net/"))
        self.assertIn("Lookalike of 'paypal'", msgs("http://paypa1.example.net/"))
        self.assertIn("Lookalike of 'microsoft'", msgs("http://rnicrosoft-support.click/"))

    def test_typosquat_near_miss(self):
        self.assertIn("Typosquat of 'google'", msgs("https://gooogle.com/"))
        self.assertIn("Typosquat of 'paypal'", msgs("https://paypall.com/"))

    def test_short_brand_names_need_delimiters(self):
        self.assertNotIn("'dhl'", msgs("https://dhlfans-notreal.example.com/"))
        self.assertIn("Impersonates 'dhl'", msgs("https://track.dhl-parcel.example.com/"))

    def test_tld_shortener_subdomains_hyphens(self):
        self.assertIn("High-abuse TLD", msgs("https://example.top/"))
        self.assertIn("shortener", msgs("https://bit.ly/abc"))
        self.assertIn("Many subdomains", msgs("https://a.b.c.d.example.com/"))
        self.assertIn("many hyphens", msgs("https://a-b-c-d.example.com/"))

    def test_keywords_and_missing_https(self):
        self.assertIn("keywords", msgs("https://example.com/login/verify"))
        self.assertIn("without HTTPS", msgs("http://example.com/login"))

    def test_scheme_malformed_redirect_encoding_port(self):
        self.assertIn("Unusual URL scheme", msgs("javascript:alert(1)"))
        self.assertIn("Unusual URL scheme", msgs("data:text/html;base64,PHNjcmlwdD4="))
        self.assertEqual(uc.analyze("http://[::1")["verdict"], "likely phishing")     # malformed
        self.assertIn("Redirect parameter", msgs("https://example.com/r?next=https://evil.example"))
        self.assertIn("percent-encoding", msgs("https://exa%6dple.com/"))
        self.assertIn("Non-standard port", msgs("http://example.com:8080/"))

    def test_url_without_scheme_is_handled(self):
        self.assertEqual(uc.analyze("paypa1-secure-login.top/verify")["host"], "paypa1-secure-login.top")

    def test_score_is_capped_and_findings_sorted(self):
        r = uc.analyze("http://xn--pple-43d.com@192.0.2.1/login/verify/account/password?next=http://x.top")
        self.assertLessEqual(r["score"], 100)
        pts = [f["points"] for f in r["findings"]]
        self.assertEqual(pts, sorted(pts, reverse=True))


class FalsePositiveTests(unittest.TestCase):
    LEGIT = ["https://www.google.com/search?q=cats", "https://github.com/2005agyemangr-ai/repo", "https://aws.amazon.com/console/",
             "https://login.microsoftonline.com/common/oauth2/authorize", "https://www.apple.com/shop/buy-iphone",
             "https://www.paypal.com/myaccount/summary", "https://mail.google.com/mail/u/0/#inbox", "https://www.dhl.com/gb-en/home.html",
             "https://www.mtn.com.gh/personal/", "https://en.wikipedia.org/wiki/Phishing", "https://docs.python.org/3/library/re.html",
             "https://www.linkedin.com/in/someone", "https://example.org/weekly/42"]

    def test_known_legitimate_urls_stay_low_risk(self):
        for url in self.LEGIT:
            self.assertEqual(uc.analyze(url)["verdict"], "low risk", f"{url}: {msgs(url)}")


class KnownLimitationTests(unittest.TestCase):
    """Documented in the README: a brand name embedded in an innocent domain is over-flagged, but never as phishing."""

    def test_embedded_brand_is_suspicious_at_worst(self):
        for url in ("https://www.applebees.com/en", "https://googleplex-cafe.example.org/"):
            self.assertEqual(uc.analyze(url)["verdict"], "suspicious", url)


class NoNetworkTests(unittest.TestCase):
    def test_analysis_never_touches_the_network(self):
        boom = mock.Mock(side_effect=AssertionError("network access attempted"))
        with mock.patch.object(socket, "socket", boom), mock.patch.object(socket, "getaddrinfo", boom), \
                mock.patch.object(socket, "gethostbyname", boom):
            for url in ("https://paypa1-secure-login.top/verify", "http://3221225985/x", "https://xn--pple-43d.com"):
                uc.analyze(url)
        boom.assert_not_called()


class CLITests(unittest.TestCase):
    def run_cli(self, *args):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = uc.main(list(args))
        return code, buf.getvalue()

    def test_demo_runs_and_flags_phishing(self):
        code, out = self.run_cli("--demo")
        self.assertEqual(code, 1)
        self.assertIn("likely phishing", out); self.assertIn("No network requests were made", out)

    def test_sample_file_expectations(self):
        results = [uc.analyze(u) for u in uc.read_urls(SAMPLES)]
        verdicts = [r["verdict"] for r in results]
        self.assertEqual(verdicts.count("likely phishing"), 8)
        self.assertGreaterEqual(verdicts.count("suspicious"), 1)
        self.assertTrue(all(v == "low risk" for v in verdicts[:4]))

    def test_json_and_quiet(self):
        code, out = self.run_cli("--demo", "--json", "--quiet")
        data = json.loads(out)
        self.assertTrue(data and all(r["verdict"] != "low risk" for r in data))

    def test_clean_url_exit_zero(self):
        self.assertEqual(self.run_cli("https://www.github.com/")[0], 0)

    def test_read_urls_skips_comments_and_blanks(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as f:
            f.write("# c\n\nhttps://a.example\n  # x\nhttps://b.example\n")
        try:
            self.assertEqual(uc.read_urls(f.name), ["https://a.example", "https://b.example"])
        finally:
            os.unlink(f.name)

    def test_no_arguments_is_an_error(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            uc.main([])

    def test_unicode_input_does_not_crash(self):
        self.run_cli("https://\u6f22\u5b57.example/\u2713")


if __name__ == "__main__":
    unittest.main()
