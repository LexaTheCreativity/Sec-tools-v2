"""Run from the Sec-tools-v2 folder: python -m unittest"""

import io
import unittest
from pathlib import Path

from app import app
from tools.phishing_analyzer.analyzer import (
    analyze_email, analyze_urls, calculate_risk, get_url_domain,
)

TOOL = Path(__file__).resolve().parent.parent


def sample(name):
    return (TOOL / "sample_emails" / name).read_bytes()


class AnalyzerTests(unittest.TestCase):
    def test_phishing_sample(self):
        report = analyze_email(sample("phishing.eml"))
        self.assertEqual((report["risk_score"], report["risk_level"]), (100, "CRITICAL"))
        self.assertEqual({f["indicator"] for f in report["indicators"]}, {
            "From/Reply-To domain mismatch", "From/Return-Path domain mismatch",
            "SPF authentication failed", "No DKIM signature", "DMARC authentication failed",
            "Possible domain spoofing of paypal.com", "High urgency language detected",
            "Multiple suspicious phrases detected", "Generic greeting used",
            "Credential/sensitive data request", "URL uses IP address instead of domain",
            "Dangerous attachment type: .exe", "Double extension detected"})

    def test_legitimate_sample(self):
        report = analyze_email(sample("legitimate.eml"))
        self.assertEqual((report["risk_score"], report["indicators"]), (0, []))

    def test_risk_boundaries(self):
        levels = [calculate_risk(s)[0] for s in (19, 20, 44, 45, 69, 70)]
        self.assertEqual(levels, ["LOW", "MEDIUM", "MEDIUM", "HIGH", "HIGH", "CRITICAL"])

    def test_url_checks(self):
        def names(url):
            return [f["indicator"] for f in analyze_urls(url, "")[0]]
        self.assertEqual(names("https://microsoft.com/a"), [])  # contains "t.co"
        self.assertEqual(names("https://t.co/a"), ["URL shortener detected"])
        self.assertEqual(names("http://203.0.113.9:8080/a"), ["URL uses IP address instead of domain"])
        self.assertEqual(names("http://a.example/%41%42%43%44"), ["Heavily encoded/obfuscated URL"])
        self.assertEqual(names("http://prizes.xyz/"), ["Suspicious TLD detected (.xyz)"])
        self.assertEqual(get_url_domain("https://www.wellsfargo.com"), "wellsfargo.com")

    def test_unknown_charset(self):
        raw = b"From: a@b.example\nContent-Type: text/plain; charset=nope\n\nbitcoin"
        self.assertIn("Suspicious phrases detected",
                      [f["indicator"] for f in analyze_email(raw)["indicators"]])


class WebTests(unittest.TestCase):
    def post(self, data, name="mail.eml"):
        return app.test_client().post("/phishing_analyzer/analyze", data={"emailfile": (io.BytesIO(data), name)})

    def test_home_links_to_tool(self):
        self.assertIn('href="/phishing_analyzer/"', app.test_client().get("/").text)

    def test_report_page(self):
        response = self.post(sample("phishing.eml"))
        self.assertEqual(response.status_code, 200)
        self.assertIn("HIGH PROBABILITY PHISHING", response.text)

    def test_bad_uploads(self):
        self.assertEqual(app.test_client().post("/phishing_analyzer/analyze").status_code, 400)
        self.assertEqual(self.post(b"hello", "notes.txt").status_code, 400)
        self.assertEqual(self.post(b"").status_code, 400)
        self.assertEqual(self.post(b"x" * (26 * 1024 * 1024)).status_code, 413)

    def test_email_html_is_escaped(self):
        response = self.post(b"From: <script>alert(1)</script>@evil.example\n\nhi </script>")
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("<script>alert(1)", response.text)


if __name__ == "__main__":
    unittest.main()
