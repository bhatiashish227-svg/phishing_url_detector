from django.contrib import admin
from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse

from .analyzer import (
    CLASSIFICATION_HIGH_RISK,
    CLASSIFICATION_LEGITIMATE,
    CLASSIFICATION_SUSPICIOUS,
    MAX_URL_LENGTH,
    analyze_url,
    validate_url_syntax,
)
from .examples import SAFE_TEST_EXAMPLES
from .forms import URLScanForm
from .models import URLScan

User = get_user_model()


def _finding_map(result):
    return {f.code: f for f in result.findings}


class AnalyzerEngineTests(TestCase):
    def test_clean_https_url_is_legitimate(self):
        result = analyze_url("https://www.example.com/docs/getting-started")
        self.assertEqual(result.classification, CLASSIFICATION_LEGITIMATE)
        self.assertEqual(result.risk_score, 0)
        self.assertEqual(result.triggered_count, 0)
        self.assertEqual(result.scheme, "https")
        self.assertEqual(result.components["registered_domain"], "example.com")

    def test_missing_https_triggers_rule(self):
        result = analyze_url("http://www.example.com/about")
        f = _finding_map(result)["missing_https"]
        self.assertTrue(f.triggered)
        self.assertEqual(f.points, 15)
        self.assertEqual(result.classification, CLASSIFICATION_LEGITIMATE)

    def test_ipv4_and_ipv6_hostnames_detected(self):
        ipv4 = analyze_url("https://192.0.2.15/home")
        self.assertTrue(_finding_map(ipv4)["ip_hostname"].triggered)
        self.assertEqual(_finding_map(ipv4)["ip_hostname"].points, 25)
        self.assertTrue(ipv4.components["is_ip"])

        ipv6 = analyze_url("https://[2001:db8::1]/home")
        self.assertTrue(_finding_map(ipv6)["ip_hostname"].triggered)

    def test_obfuscated_hex_and_decimal_ip_detected(self):
        dec_ip = analyze_url("http://3221225985/login")
        self.assertTrue(_finding_map(dec_ip)["ip_hostname"].triggered)

        hex_ip = analyze_url("http://0xc0000201/home")
        self.assertTrue(_finding_map(hex_ip)["ip_hostname"].triggered)

    def test_unusual_url_length_tiers(self):
        medium = analyze_url("https://example.com/" + ("a" * 65))  # 85 chars
        self.assertEqual(_finding_map(medium)["url_length"].points, 8)

        long_url = analyze_url("https://example.com/" + ("a" * 105))  # 125 chars
        self.assertEqual(_finding_map(long_url)["url_length"].points, 15)

    def test_suspicious_keywords_scaling(self):
        one_kw = analyze_url("https://example.com/login")
        self.assertEqual(_finding_map(one_kw)["suspicious_keywords"].points, 7)

        two_kw = analyze_url("https://example.com/login/verify")
        self.assertEqual(_finding_map(two_kw)["suspicious_keywords"].points, 14)

        many_kw = analyze_url("https://example.com/secure/login/verify-account/password")
        self.assertEqual(_finding_map(many_kw)["suspicious_keywords"].points, 20)

    def test_excessive_subdomains_and_multipart_suffix(self):
        uk_normal = analyze_url("https://www.example.co.uk/home")
        self.assertFalse(_finding_map(uk_normal)["excessive_subdomains"].triggered)

        two_sub = analyze_url("https://a.b.example.com/home")
        self.assertEqual(_finding_map(two_sub)["excessive_subdomains"].points, 8)

        three_sub = analyze_url("https://a.b.c.example.com/home")
        self.assertEqual(_finding_map(three_sub)["excessive_subdomains"].points, 15)

    def test_url_shortener_detected(self):
        result = analyze_url("http://bit.ly/demo-safe-test")
        f = _finding_map(result)
        self.assertTrue(f["url_shortener"].triggered)
        self.assertTrue(f["missing_https"].triggered)
        self.assertEqual(result.risk_score, 30)
        self.assertEqual(result.classification, CLASSIFICATION_SUSPICIOUS)

    def test_special_characters_and_score_cap(self):
        url = (
            "http://user@xn--paypal-login-update-account.verify.a.bit.ly:8443"
            "/banking/confirm//signin?a=1%202&b=3%204&c=5%206&d=7&urgent=true"
        )
        result = analyze_url(url)
        f = _finding_map(result)
        self.assertTrue(f["special_characters"].triggered)
        self.assertLessEqual(f["special_characters"].points, 20)
        self.assertTrue(f["url_shortener"].triggered)
        self.assertTrue(f["domain_anomalies"].triggered)
        self.assertGreater(result.components["raw_score"], 100)
        self.assertEqual(result.risk_score, 100)
        self.assertEqual(result.classification, CLASSIFICATION_HIGH_RISK)

    def test_all_safe_examples_match_expected_classification(self):
        expected_map = {
            "Legitimate": CLASSIFICATION_LEGITIMATE,
            "Suspicious": CLASSIFICATION_SUSPICIOUS,
            "High Risk": CLASSIFICATION_HIGH_RISK,
        }
        for sample in SAFE_TEST_EXAMPLES:
            res = analyze_url(sample["url"])
            self.assertEqual(
                res.classification,
                expected_map[sample["expected"]],
                msg=f"Sample '{sample['key']}' scored {res.risk_score} ({res.classification})",
            )

    def test_validate_url_syntax_rejects_dangerous_and_malformed_inputs(self):
        bad_inputs = [
            "",
            "   ",
            "example.com/no-scheme",
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "file:///etc/passwd",
            "ftp://example.com/file.txt",
            "https://example.com/with spaces",
            "https://example.com:99999/bad-port",
            "https://example.com/\x00bad",
            "https://example.com/" + ("x" * (MAX_URL_LENGTH + 10)),
        ]
        for bad in bad_inputs:
            with self.assertRaises(ValueError, msg=f"Should reject: {bad!r}"):
                validate_url_syntax(bad)


class URLScanFormTests(TestCase):
    def test_valid_url_passes_form(self):
        form = URLScanForm(data={"url": "https://www.example.com/page"})
        self.assertTrue(form.is_valid())

    def test_javascript_scheme_rejected(self):
        form = URLScanForm(data={"url": "javascript:alert(1)"})
        self.assertFalse(form.is_valid())
        self.assertIn("url", form.errors)


class ScannerViewsAndSecurityTests(TestCase):
    def setUp(self):
        self.password = "Str0ng!Pass2026"
        self.user_a = User.objects.create_user(
            username="alice", email="alice@example.com", password=self.password
        )
        self.user_b = User.objects.create_user(
            username="bob", email="bob@example.com", password=self.password
        )

    def test_dashboard_requires_login(self):
        response = self.client.get(reverse("scanner:dashboard"))
        self.assertEqual(response.status_code, 302)
        self.assertIn(reverse("accounts:login"), response["Location"])

    def test_submit_scan_persists_to_sqlite_and_renders_report(self):
        self.client.force_login(self.user_a)
        target = "http://192.0.2.45:8080/secure/login/verify-account?password=reset"
        response = self.client.post(reverse("scanner:scan_submit"), {"url": target})
        self.assertEqual(URLScan.objects.count(), 1)
        scan = URLScan.objects.first()
        self.assertEqual(scan.user, self.user_a)
        self.assertEqual(scan.classification, URLScan.Classification.HIGH_RISK)
        self.assertRedirects(response, reverse("scanner:scan_detail", args=[scan.pk]))

        detail = self.client.get(reverse("scanner:scan_detail", args=[scan.pk]))
        self.assertEqual(detail.status_code, 200)
        # Submitted URL must be rendered inert, never as an href anchor.
        self.assertNotContains(detail, f'href="{target}"')
        self.assertContains(detail, scan.hostname)

    def test_user_cannot_view_or_delete_other_users_scan(self):
        self.client.force_login(self.user_a)
        self.client.post(
            reverse("scanner:scan_submit"),
            {"url": "https://www.example.com/private"},
        )
        scan = URLScan.objects.first()

        self.client.force_login(self.user_b)
        view_resp = self.client.get(reverse("scanner:scan_detail", args=[scan.pk]))
        self.assertEqual(view_resp.status_code, 404)

        del_resp = self.client.post(reverse("scanner:scan_delete", args=[scan.pk]))
        self.assertEqual(del_resp.status_code, 404)
        self.assertTrue(URLScan.objects.filter(pk=scan.pk).exists())

    def test_invalid_scan_returns_400_without_saving(self):
        self.client.force_login(self.user_a)
        response = self.client.post(
            reverse("scanner:scan_submit"),
            {"url": "javascript:alert(1)"},
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(URLScan.objects.count(), 0)

    def test_xss_payload_is_html_escaped_in_report(self):
        self.client.force_login(self.user_a)
        payload = "https://example.com/?q=<script>alert(1)</script>"
        response = self.client.post(reverse("scanner:scan_submit"), {"url": payload})
        scan = URLScan.objects.first()
        self.assertRedirects(response, reverse("scanner:scan_detail", args=[scan.pk]))

        detail = self.client.get(reverse("scanner:scan_detail", args=[scan.pk]))
        self.assertNotContains(detail, "<script>alert(1)</script>")
        self.assertContains(detail, "&lt;script&gt;alert(1)&lt;/script&gt;")

    def test_history_filtering_sorting_and_delete(self):
        self.client.force_login(self.user_a)
        self.client.post(reverse("scanner:scan_submit"), {"url": "https://www.example.com/clean"})
        self.client.post(
            reverse("scanner:scan_submit"),
            {"url": "http://192.0.2.99:8080/login/verify-account/password"},
        )

        filtered = self.client.get(
            reverse("scanner:history"),
            {"classification": "high_risk", "q": "192.0.2.99", "sort": "highest_risk"},
        )
        self.assertEqual(filtered.status_code, 200)
        self.assertEqual(filtered.context["total_matching"], 1)

        scan = URLScan.objects.filter(classification="high_risk").first()
        del_resp = self.client.post(reverse("scanner:scan_delete", args=[scan.pk]))
        self.assertRedirects(del_resp, reverse("scanner:history"))
        self.assertEqual(URLScan.objects.count(), 1)

    def test_secondary_pages_and_admin_registration(self):
        self.client.force_login(self.user_a)
        for route in ("scanner:dashboard", "scanner:history", "scanner:examples", "scanner:about"):
            resp = self.client.get(reverse(route))
            self.assertEqual(resp.status_code, 200, msg=f"Route {route} failed")

        self.assertIn(URLScan, admin.site._registry)
