import unittest

from zonelint.zone import (
    logical_lines,
    normalize_name,
    parse_ttl,
    parse_zone,
    _tokenize_line,
)


class NormalizeTests(unittest.TestCase):
    def test_at_is_origin(self):
        self.assertEqual(normalize_name("@", "example.com."), "example.com.")

    def test_relative_name_gets_origin(self):
        self.assertEqual(normalize_name("www", "example.com."), "www.example.com.")

    def test_absolute_name_keeps_dot(self):
        self.assertEqual(normalize_name("www.other.net.", "example.com."), "www.other.net.")

    def test_name_is_lowercased(self):
        self.assertEqual(normalize_name("WWW", "Example.COM."), "www.example.com.")


class TtlTests(unittest.TestCase):
    def test_plain_seconds(self):
        self.assertEqual(parse_ttl("3600"), 3600)

    def test_hours(self):
        self.assertEqual(parse_ttl("1h"), 3600)

    def test_compound(self):
        self.assertEqual(parse_ttl("2h30m"), 9000)

    def test_days(self):
        self.assertEqual(parse_ttl("1d"), 86400)

    def test_not_a_ttl(self):
        self.assertIsNone(parse_ttl("1x"))
        self.assertIsNone(parse_ttl("IN"))


class TokenizeTests(unittest.TestCase):
    def test_quoted_string_is_one_token(self):
        self.assertEqual(_tokenize_line('a TXT "hello world"'), ["a", "TXT", '"hello world"'])

    def test_comment_is_dropped(self):
        self.assertEqual(_tokenize_line("a A 1.2.3.4 ; note"), ["a", "A", "1.2.3.4"])

    def test_semicolon_inside_quotes_survives(self):
        self.assertEqual(_tokenize_line('a TXT "x;y"'), ["a", "TXT", '"x;y"'])


class LogicalLineTests(unittest.TestCase):
    def test_parentheses_join_lines(self):
        text = (
            "@ IN SOA ns1 admin (\n"
            "    2024010101 ; serial\n"
            "    3600 600 604800 300 )\n"
        )
        lines = logical_lines(text)
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0][0], 1)
        self.assertIn("2024010101", lines[0][1])
        self.assertNotIn(";", lines[0][1])

    def test_blank_owner_is_flagged(self):
        lines = logical_lines("www A 1.2.3.4\n    AAAA ::1\n")
        self.assertFalse(lines[0][2])
        self.assertTrue(lines[1][2])


ZONE_TEXT = """
$ORIGIN example.com.
$TTL 3600
@   IN SOA ns1.example.com. hostmaster.example.com. (
        2024010101 7200 900 1209600 300 )
    IN NS  ns1.example.com.
    IN NS  ns2.example.com.
@   IN MX  10 mail.example.com.
ns1 IN A   192.0.2.1
ns2 IN A   192.0.2.2
mail IN A  192.0.2.3
www IN CNAME example.com.
"""


class ParseZoneTests(unittest.TestCase):
    def test_records_and_ttl(self):
        zone = parse_zone(ZONE_TEXT, "example.com.")
        self.assertEqual(zone.origin, "example.com.")
        self.assertEqual(zone.default_ttl, 3600)
        self.assertEqual(len(zone.records), 8)
        soa = zone.of_type("SOA")[0]
        self.assertEqual(soa.owner, "example.com.")
        self.assertEqual(soa.rdata[0], "ns1.example.com.")
        self.assertEqual(soa.rdata[3], "7200")

    def test_blank_owner_inherits(self):
        zone = parse_zone(ZONE_TEXT, "example.com.")
        ns = zone.of_type("NS")
        self.assertEqual({r.owner for r in ns}, {"example.com."})
        self.assertEqual(len(ns), 2)

    def test_relative_rdata_is_absolute(self):
        zone = parse_zone(ZONE_TEXT, "example.com.")
        mx = zone.of_type("MX")[0]
        self.assertEqual(mx.target_name(), "mail.example.com.")

    def test_ttl_and_class_in_either_order(self):
        text = "$ORIGIN x.test.\n@ 600 IN A 192.0.2.1\n@ IN 900 A 192.0.2.2\n"
        zone = parse_zone(text, "x.test.")
        self.assertEqual([r.ttl for r in zone.records], [600, 900])

    def test_origin_change_applies(self):
        text = (
            "$ORIGIN x.test.\n@ IN A 192.0.2.1\n"
            "$ORIGIN sub.x.test.\n@ IN A 192.0.2.2\n"
        )
        zone = parse_zone(text, "x.test.")
        self.assertEqual(zone.records[1].owner, "sub.x.test.")

    def test_unknown_type_is_an_error(self):
        zone = parse_zone("$ORIGIN x.test.\n@ IN BOGUS 1\n", "x.test.")
        self.assertEqual(len(zone.errors), 1)
        self.assertIn("BOGUS", zone.errors[0][1])

    def test_no_ttl_leaves_none(self):
        zone = parse_zone("$ORIGIN x.test.\n@ IN A 192.0.2.1\n", "x.test.")
        self.assertIsNone(zone.records[0].ttl)

    def test_srv_target_is_last_token(self):
        text = "$ORIGIN x.test.\n_sip._tcp 300 IN SRV 10 20 5060 sip.x.test.\n"
        zone = parse_zone(text, "x.test.")
        self.assertEqual(zone.records[0].target_name(), "sip.x.test.")


if __name__ == "__main__":
    unittest.main()
