import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from zonelint.cli import main

GOOD = """$ORIGIN example.com.
$TTL 3600
@   IN SOA ns1.example.com. hostmaster.example.com. ( 2024010101 7200 900 1209600 300 )
    IN NS  ns1.example.com.
    IN NS  ns2.example.com.
@   IN MX  10 mail.example.com.
ns1 IN A   192.0.2.1
ns2 IN A   192.0.2.2
mail IN A  192.0.2.3
www IN A   192.0.2.4
"""

BAD = GOOD + "broken IN CNAME missing.example.com.\n"


class CliTests(unittest.TestCase):
    def run_cli(self, args, stdin=None):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def write(self, text):
        handle = tempfile.NamedTemporaryFile("w", suffix=".zone", delete=False, encoding="utf-8")
        handle.write(text)
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return handle.name

    def test_clean_zone_exits_zero(self):
        code, out, _ = self.run_cli([self.write(GOOD)])
        self.assertEqual(code, 0)
        self.assertIn("no findings", out)

    def test_medium_finding_passes_default_threshold(self):
        code, out, _ = self.run_cli([self.write(BAD)])
        self.assertEqual(code, 0)
        self.assertIn("dangling-target", out)

    def test_fail_on_medium(self):
        code, _, _ = self.run_cli([self.write(BAD), "--fail-on", "medium"])
        self.assertEqual(code, 1)

    def test_fail_on_never(self):
        code, _, _ = self.run_cli([self.write(BAD), "--fail-on", "never"])
        self.assertEqual(code, 0)

    def test_json_output(self):
        code, out, _ = self.run_cli([self.write(BAD), "--format", "json"])
        payload = json.loads(out)
        self.assertEqual(payload["origin"], "example.com.")
        self.assertEqual(payload["records"], 9)
        self.assertEqual(payload["findings"][0]["check"], "dangling-target")

    def test_origin_from_flag_when_missing(self):
        text = GOOD.split("\n", 1)[1]
        code, out, _ = self.run_cli([self.write(text), "--origin", "example.com."])
        self.assertEqual(code, 0)
        self.assertIn("example.com.", out)

    def test_missing_origin_exits_two(self):
        text = GOOD.split("\n", 1)[1]
        code, _, err = self.run_cli([self.write(text)])
        self.assertEqual(code, 2)
        self.assertIn("$ORIGIN", err)

    def test_unreadable_file_exits_two(self):
        code, _, err = self.run_cli(["/nonexistent/zone.db"])
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)

    def test_list_checks(self):
        code, out, _ = self.run_cli(["-", "--list-checks"])
        self.assertEqual(code, 0)
        self.assertIn("missing-soa", out)
        self.assertIn("cname-at-apex", out)

    def test_high_severity_exits_one_by_default(self):
        broken = GOOD + "www IN CNAME example.com.\n"
        code, out, _ = self.run_cli([self.write(broken)])
        self.assertEqual(code, 1)
        self.assertIn("cname-with-other-data", out)


if __name__ == "__main__":
    unittest.main()
