import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import originslip as o  # noqa: E402
from originslip.cli import main  # noqa: E402

EX = os.path.join(ROOT, "examples")


def rules(findings):
    return sorted({f.rule for f in findings})


def scan_text(name, text, domains=None):
    d = tempfile.mkdtemp()
    p = os.path.join(d, name)
    with open(p, "w") as fh:
        fh.write(text)
    return o.scan([p], domains)[1]


class Pattern(unittest.TestCase):
    def test_wildcard_without_dot_boundary(self):
        f = o.test_pattern(r"^https://.*example\.com$")
        self.assertIn("no-dot-boundary-before-domain", rules(f))
        self.assertIn("https://evilexample.com", f[0].bypasses)

    def test_missing_end_anchor_under_match(self):
        self.assertIn("missing-end-anchor", rules(o.test_pattern(r"^https://(.*\.)?example\.com", "match")))

    def test_same_regex_safe_under_fullmatch(self):
        self.assertEqual(o.test_pattern(r"^https://(.*\.)?example\.com", "fullmatch"), [])

    def test_unescaped_dot(self):
        f = o.test_pattern(r"^https://api.example\.com$")
        self.assertEqual(rules(f), ["unescaped-dot"])
        self.assertIn("https://apixexample.com", f[0].bypasses)

    def test_strict_subdomain_regex_clean(self):
        self.assertEqual(o.test_pattern(r"^https://([a-z0-9-]+\.)?example\.com$"), [])

    def test_exact_match_clean(self):
        self.assertEqual(o.test_pattern(r"^https://example\.com$"), [])

    def test_plain_http_low(self):
        f = o.test_pattern(r"^https?://example\.com$")
        self.assertEqual([(x.rule, x.severity) for x in f], [("plain-http", "low")])

    def test_match_anywhere(self):
        f = o.test_pattern(r"example\.com")
        self.assertIn("missing-end-anchor", rules(f))
        self.assertIn("no-dot-boundary-before-domain", rules(f))

    def test_dotstar_is_unrelated_host(self):
        self.assertEqual(rules(o.test_pattern(r"^https://.*$", domains=["example.com"])), ["unrelated-host"])

    def test_no_domain_info(self):
        f = o.test_pattern(r"^https://[a-z]+$")
        self.assertIn(f[0].rule, ("unrelated-host", "no-domain"))

    def test_bad_regex(self):
        self.assertEqual(rules(o.test_pattern(r"^https://(example\.com$")), ["unparsable"])

    def test_case_insensitive(self):
        f = o.test_pattern(r"^HTTPS://.*EXAMPLE\.COM$", ignorecase=True)
        self.assertIn("no-dot-boundary-before-domain", rules(f))

    def test_co_uk_registrable(self):
        self.assertEqual(o.registrable("a.b.example.co.uk"), "example.co.uk")
        self.assertEqual(o.test_pattern(r"^https://([a-z]+\.)?example\.co\.uk$"), [])

    def test_domain_override(self):
        f = o.test_pattern(r"^https://(www|api)\.example\.com$", domains=["example.com"])
        self.assertEqual(f, [])

    def test_intended_domains(self):
        self.assertEqual(o.intended_domains(r"^https://(.*\.)?example\.com$"), ["example.com"])
        self.assertEqual(o.intended_domains(r"^https:\/\/api.example\.org"), ["api.example.org"])


class Extract(unittest.TestCase):
    def test_nginx_if_and_map(self):
        checks, f = o.scan([os.path.join(EX, "nginx")])
        self.assertEqual(checks, 3)
        r = {(x.line, x.rule) for x in f}
        self.assertIn((6, "no-dot-boundary-before-domain"), r)
        self.assertIn((14, "missing-end-anchor"), r)
        self.assertFalse(any(x.line == 15 for x in f))

    def test_nginx_credentials_raise_severity(self):
        f = o.scan([os.path.join(EX, "nginx")])[1]
        self.assertTrue(all(x.severity == "high" for x in f))

    def test_django(self):
        f = o.scan([os.path.join(EX, "django")])[1]
        r = {(x.rule, x.framework) for x in f}
        self.assertIn(("null-allowed", "django-cors-headers"), r)
        self.assertIn(("missing-end-anchor", "django-cors-headers"), r)
        self.assertFalse(any("\\w+" in x.pattern for x in f))

    def test_fastapi_fullmatch_clean(self):
        checks, f = o.scan([os.path.join(EX, "fastapi")])
        self.assertEqual(checks, 1)
        self.assertEqual(f, [])

    def test_express(self):
        f = o.scan([os.path.join(EX, "express")])[1]
        r = {(x.rule, x.framework) for x in f}
        self.assertIn(("missing-end-anchor", "express cors"), r)
        self.assertIn(("no-dot-boundary-before-domain", "js string check"), r)

    def test_safe_js_clean(self):
        checks, f = o.scan([os.path.join(EX, "safe")])
        self.assertEqual((checks, f), (1, []))

    def test_new_regexp(self):
        f = scan_text("a.js", 'const re = new RegExp("^https://.*\\\\.example\\\\.com");\nif (re.test(req.headers.origin)) {}\n')
        self.assertIn("missing-end-anchor", rules(f))

    def test_regex_dot_test(self):
        f = scan_text("b.ts", "if (/example\\.com$/.test(origin)) allow();\n")
        self.assertIn("no-dot-boundary-before-domain", rules(f))

    def test_python_in_check(self):
        f = scan_text("c.py", "if 'example.com' in request_origin:\n    allow()\n")
        self.assertIn("missing-end-anchor", rules(f))

    def test_startswith_check(self):
        f = scan_text("d.py", "if origin.startswith('https://example.com'):\n    ok = 1\n")
        self.assertEqual(rules(f), ["missing-end-anchor"])

    def test_endswith_with_dot_clean(self):
        self.assertEqual(scan_text("e.js", "if (origin.endsWith('.example.com')) ok();\n"), [])

    def test_flask_cors_regex(self):
        f = scan_text("f.py", "CORS(app, origins=[r'https://.*example\\.com'], supports_credentials=True)\n")
        self.assertTrue(f and f[0].framework == "flask-cors" and f[0].severity == "high")

    def test_skips_node_modules(self):
        d = tempfile.mkdtemp()
        os.makedirs(os.path.join(d, "node_modules"))
        with open(os.path.join(d, "node_modules", "x.js"), "w") as fh:
            fh.write("cors({origin: /example\\.com/})")
        self.assertEqual(o.scan([d])[0], 0)


class Cli(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-m", "originslip", *args], cwd=ROOT, capture_output=True, text=True)

    def test_exit_code_fail(self):
        self.assertEqual(self.run_cli("examples").returncode, 1)

    def test_exit_code_clean(self):
        self.assertEqual(self.run_cli("examples/safe").returncode, 0)

    def test_fail_on_never(self):
        self.assertEqual(self.run_cli("examples", "--fail-on", "never").returncode, 0)

    def test_json(self):
        data = json.loads(self.run_cli("examples", "--format", "json").stdout)
        self.assertGreaterEqual(len(data["findings"]), 5)

    def test_md(self):
        out = self.run_cli("--regex", "example\\.com", "--format", "md").stdout
        self.assertIn("| Location |", out)

    def test_main_requires_input(self):
        with self.assertRaises(SystemExit):
            main([])


if __name__ == "__main__":
    unittest.main()
