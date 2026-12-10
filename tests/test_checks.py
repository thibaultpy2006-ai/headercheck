import unittest
from contextlib import redirect_stdout
from io import StringIO

from headercheck.checks import FetchResult, analyze
from headercheck.cli import main


def fr(url="https://example.com/", headers=None, status=200):
    return FetchResult(url=url, status_code=status, headers=headers or {})


def by_name(results, name):
    return next(r for r in results if r.name == name)


def severities(result):
    return [f.severity for f in result.findings]


class HstsTests(unittest.TestCase):
    def test_absent_on_https_is_critical(self):
        result = by_name(analyze(fr()), "Strict-Transport-Security")
        self.assertEqual(severities(result), ["critical"])

    def test_not_applicable_on_http(self):
        result = by_name(analyze(fr(url="http://example.com/")), "Strict-Transport-Security")
        self.assertEqual(severities(result), ["info"])

    def test_short_max_age_is_a_warning(self):
        result = by_name(analyze(fr(headers={"Strict-Transport-Security": "max-age=600"})), "Strict-Transport-Security")
        self.assertIn("warning", severities(result))

    def test_long_max_age_with_subdomains_is_ok(self):
        headers = {"Strict-Transport-Security": "max-age=31536000; includeSubDomains"}
        result = by_name(analyze(fr(headers=headers)), "Strict-Transport-Security")
        self.assertEqual(severities(result), ["ok"])

    def test_missing_include_subdomains_is_a_warning(self):
        result = by_name(analyze(fr(headers={"Strict-Transport-Security": "max-age=31536000"})), "Strict-Transport-Security")
        self.assertIn("warning", severities(result))


class CspTests(unittest.TestCase):
    def test_absent_is_a_warning(self):
        self.assertEqual(severities(by_name(analyze(fr()), "Content-Security-Policy")), ["warning"])

    def test_unsafe_inline_is_a_warning(self):
        headers = {"Content-Security-Policy": "default-src 'self'; script-src 'unsafe-inline'"}
        result = by_name(analyze(fr(headers=headers)), "Content-Security-Policy")
        self.assertIn("warning", severities(result))

    def test_strict_policy_is_ok(self):
        headers = {"Content-Security-Policy": "default-src 'self'"}
        result = by_name(analyze(fr(headers=headers)), "Content-Security-Policy")
        self.assertEqual(severities(result), ["ok"])


class FrameOptionsTests(unittest.TestCase):
    def test_absent_is_a_warning(self):
        result = by_name(analyze(fr()), "X-Frame-Options / frame-ancestors")
        self.assertEqual(severities(result), ["warning"])

    def test_deny_is_ok(self):
        result = by_name(analyze(fr(headers={"X-Frame-Options": "DENY"})), "X-Frame-Options / frame-ancestors")
        self.assertEqual(severities(result), ["ok"])

    def test_csp_frame_ancestors_is_enough(self):
        headers = {"Content-Security-Policy": "frame-ancestors 'none'"}
        result = by_name(analyze(fr(headers=headers)), "X-Frame-Options / frame-ancestors")
        self.assertEqual(severities(result), ["ok"])


class ContentTypeOptionsTests(unittest.TestCase):
    def test_nosniff_is_ok(self):
        result = by_name(analyze(fr(headers={"X-Content-Type-Options": "nosniff"})), "X-Content-Type-Options")
        self.assertEqual(severities(result), ["ok"])

    def test_absent_is_a_warning(self):
        self.assertEqual(severities(by_name(analyze(fr()), "X-Content-Type-Options")), ["warning"])


class ReferrerPolicyTests(unittest.TestCase):
    def test_unsafe_url_is_a_warning(self):
        result = by_name(analyze(fr(headers={"Referrer-Policy": "unsafe-url"})), "Referrer-Policy")
        self.assertIn("warning", severities(result))

    def test_strict_origin_is_ok(self):
        headers = {"Referrer-Policy": "strict-origin-when-cross-origin"}
        result = by_name(analyze(fr(headers=headers)), "Referrer-Policy")
        self.assertEqual(severities(result), ["ok"])


class ServerBannerTests(unittest.TestCase):
    def test_version_disclosure_is_informational(self):
        result = by_name(analyze(fr(headers={"Server": "nginx/1.18.0"})), "Server / X-Powered-By")
        self.assertEqual(severities(result), ["info"])

    def test_no_banner_is_ok(self):
        self.assertEqual(severities(by_name(analyze(fr()), "Server / X-Powered-By")), ["ok"])


class AnalyzeTests(unittest.TestCase):
    def test_returns_seven_checks(self):
        names = [r.name for r in analyze(fr())]
        self.assertEqual(len(names), 7)
        self.assertEqual(len(set(names)), 7)


class CliTests(unittest.TestCase):
    def run_cli(self, argv):
        out = StringIO()
        with redirect_stdout(out):
            code = main(argv)
        return code, out.getvalue()

    def test_unreachable_host_exits_2(self):
        code, _ = self.run_cli(["http://this-host-does-not-exist.invalid"])
        self.assertEqual(code, 2)


class ParsingEdgeCaseTests(unittest.TestCase):
    """Cas où une lecture « par sous-chaîne » de l'en-tête donnait un mauvais verdict."""

    def test_hsts_max_age_zero_disables_protection(self):
        headers = {"Strict-Transport-Security": "max-age=0; includeSubDomains"}
        result = by_name(analyze(fr(headers=headers)), "Strict-Transport-Security")
        self.assertEqual(severities(result), ["critical"])

    def test_hsts_without_max_age_is_ignored_by_browsers(self):
        result = by_name(analyze(fr(headers={"Strict-Transport-Security": "includeSubDomains"})), "Strict-Transport-Security")
        self.assertEqual(severities(result), ["critical"])

    def test_unsafe_inline_with_nonce_is_not_flagged(self):
        headers = {"Content-Security-Policy": "script-src 'nonce-abc123' 'unsafe-inline'"}
        result = by_name(analyze(fr(headers=headers)), "Content-Security-Policy")
        self.assertEqual(severities(result), ["ok"])

    def test_unsafe_inline_only_in_style_src_is_not_a_script_issue(self):
        headers = {"Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'"}
        result = by_name(analyze(fr(headers=headers)), "Content-Security-Policy")
        self.assertEqual(severities(result), ["ok"])

    def test_wildcard_script_source_is_a_warning(self):
        headers = {"Content-Security-Policy": "default-src *"}
        result = by_name(analyze(fr(headers=headers)), "Content-Security-Policy")
        self.assertIn("warning", severities(result))
        self.assertNotIn("ok", severities(result))

    def test_frame_ancestors_wildcard_is_a_warning(self):
        headers = {"Content-Security-Policy": "default-src 'self'; frame-ancestors *"}
        result = by_name(analyze(fr(headers=headers)), "X-Frame-Options / frame-ancestors")
        self.assertEqual(severities(result), ["warning"])

    def test_referrer_policy_list_uses_last_known_value(self):
        headers = {"Referrer-Policy": "no-referrer, unsafe-url"}
        result = by_name(analyze(fr(headers=headers)), "Referrer-Policy")
        self.assertEqual(severities(result), ["warning"])
        headers = {"Referrer-Policy": "unsafe-url, strict-origin-when-cross-origin"}
        result = by_name(analyze(fr(headers=headers)), "Referrer-Policy")
        self.assertEqual(severities(result), ["ok"])


if __name__ == "__main__":
    unittest.main()
