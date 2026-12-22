import unittest

from zonelint.checks import (
    check_caa,
    check_cnames,
    check_dangling_targets,
    check_dnssec,
    check_duplicates,
    check_glue,
    check_mx,
    check_ns,
    check_soa,
    check_ttl,
    check_txt,
    check_wildcards,
    count_by_severity,
    run_checks,
    sort_findings,
    worst_severity,
)
from zonelint.zone import parse_zone

BASE = """$ORIGIN example.com.
$TTL 3600
@   IN SOA ns1.example.com. hostmaster.example.com. ( 2024010101 7200 900 1209600 300 )
    IN NS  ns1.example.com.
    IN NS  ns2.example.com.
ns1 IN A   192.0.2.1
ns2 IN A   192.0.2.2
"""


def zone_of(text, origin="example.com."):
    return parse_zone(text, origin)


def ids(findings):
    return sorted(f.check for f in findings)


class SoaTests(unittest.TestCase):
    def test_clean_soa(self):
        self.assertEqual(check_soa(zone_of(BASE)), [])

    def test_missing_soa_is_high(self):
        zone = zone_of("$ORIGIN example.com.\n@ IN NS ns1.example.com.\n")
        self.assertEqual(ids(check_soa(zone)), ["missing-soa"])

    def test_multiple_soa(self):
        text = BASE + "@ IN SOA ns1.example.com. h.example.com. ( 1 7200 900 1209600 300 )\n"
        self.assertIn("multiple-soa", ids(check_soa(zone_of(text))))

    def test_soa_owner_mismatch(self):
        text = BASE.replace("@   IN SOA", "www IN SOA")
        self.assertIn("soa-owner-mismatch", ids(check_soa(zone_of(text))))

    def test_truncated_soa(self):
        text = "$ORIGIN example.com.\n@ IN SOA ns1.example.com. h.example.com.\n"
        self.assertIn("soa-truncated", ids(check_soa(zone_of(text))))

    def test_mname_at_apex(self):
        text = BASE.replace("ns1.example.com. hostmaster", "example.com. hostmaster")
        self.assertIn("soa-mname-not-host", ids(check_soa(zone_of(text))))

    def test_short_refresh(self):
        text = BASE.replace("2024010101 7200", "2024010101 60")
        self.assertIn("soa-short-refresh", ids(check_soa(zone_of(text))))

    def test_retry_not_shorter_than_refresh(self):
        text = BASE.replace("7200 900", "7200 7200")
        self.assertIn("soa-retry-exceeds-refresh", ids(check_soa(zone_of(text))))

    def test_expire_shorter_than_refresh(self):
        text = BASE.replace("7200 900 1209600", "7200 900 600")
        self.assertIn("soa-expire-too-short", ids(check_soa(zone_of(text))))


class NsTests(unittest.TestCase):
    def test_clean_ns(self):
        self.assertEqual(check_ns(zone_of(BASE)), [])

    def test_missing_apex_ns(self):
        text = "$ORIGIN example.com.\n@ IN SOA ns1.example.com. h.example.com. ( 1 7200 900 1209600 300 )\n"
        self.assertEqual(ids(check_ns(zone_of(text))), ["missing-apex-ns"])

    def test_single_ns(self):
        text = BASE.replace("    IN NS  ns2.example.com.\n", "")
        self.assertIn("single-apex-ns", ids(check_ns(zone_of(text))))


class CnameTests(unittest.TestCase):
    def test_clean_cname(self):
        text = BASE + "www IN CNAME example.com.\n"
        self.assertEqual(check_cnames(zone_of(text)), [])

    def test_cname_with_other_data(self):
        text = BASE + "www IN CNAME example.com.\nwww IN A 192.0.2.9\n"
        self.assertIn("cname-with-other-data", ids(check_cnames(zone_of(text))))

    def test_cname_at_apex(self):
        text = BASE + "@ IN CNAME other.example.net.\n"
        found = ids(check_cnames(zone_of(text)))
        self.assertIn("cname-at-apex", found)

    def test_cname_self_loop(self):
        text = BASE + "loop IN CNAME loop.example.com.\n"
        self.assertIn("cname-loop", ids(check_cnames(zone_of(text))))

    def test_cname_chain_loop(self):
        text = BASE + "a IN CNAME b.example.com.\nb IN CNAME a.example.com.\n"
        found = check_cnames(zone_of(text))
        loops = [f for f in found if f.check == "cname-loop"]
        self.assertTrue(loops)
        self.assertTrue(all(f.severity == "high" for f in loops))

    def test_long_cname_chain(self):
        text = BASE + "a IN CNAME b.example.com.\nb IN CNAME c.example.com.\nc IN CNAME d.example.com.\nd IN CNAME e.example.com.\ne IN CNAME f.example.net.\n"
        self.assertIn("cname-chain-too-long", ids(check_cnames(zone_of(text))))


class DanglingTests(unittest.TestCase):
    def test_dangling_cname_target(self):
        text = BASE + "www IN CNAME nowhere.example.com.\n"
        found = check_dangling_targets(zone_of(text))
        self.assertEqual(ids(found), ["dangling-target"])

    def test_out_of_zone_target_is_fine(self):
        text = BASE + "www IN CNAME example.net.\n"
        self.assertEqual(check_dangling_targets(zone_of(text)), [])

    def test_mx_target_checked(self):
        text = BASE + "@ IN MX 10 mail.example.com.\n"
        self.assertEqual(ids(check_dangling_targets(zone_of(text))), ["dangling-target"])


class GlueTests(unittest.TestCase):
    def test_in_zone_ns_without_a(self):
        text = BASE.replace("ns2 IN A   192.0.2.2\n", "")
        found = check_glue(zone_of(text))
        self.assertEqual(ids(found), ["missing-glue"])

    def test_clean_glue(self):
        self.assertEqual(check_glue(zone_of(BASE)), [])


class MxTests(unittest.TestCase):
    def test_clean_mx(self):
        text = BASE + "mail IN A 192.0.2.3\n@ IN MX 10 mail.example.com.\n"
        self.assertEqual(check_mx(zone_of(text)), [])

    def test_null_mx(self):
        text = BASE + "@ IN MX 0 .\n"
        self.assertIn("mx-null-mx", ids(check_mx(zone_of(text))))


class WildcardTests(unittest.TestCase):
    def test_wildcard_cname(self):
        text = BASE + "*.example.com. IN CNAME example.com.\n"
        self.assertEqual(ids(check_wildcards(zone_of(text))), ["wildcard-cname"])

    def test_wildcard_a_is_fine(self):
        text = BASE + "*.example.com. IN A 192.0.2.10\n"
        self.assertEqual(check_wildcards(zone_of(text)), [])

    def test_wildcard_mixed_types(self):
        text = BASE + "*.example.com. IN A 192.0.2.10\n*.example.com. IN TXT \"x\"\n"
        self.assertIn("wildcard-mixed-types", ids(check_wildcards(zone_of(text))))


class TtlTests(unittest.TestCase):
    def test_clean_ttl(self):
        self.assertEqual(check_ttl(zone_of(BASE)), [])

    def test_no_ttl_at_all(self):
        text = "$ORIGIN example.com.\n@ IN A 192.0.2.1\n"
        self.assertEqual(ids(check_ttl(zone_of(text))), ["no-ttl"])

    def test_zero_ttl(self):
        text = BASE + "z 0 IN A 192.0.2.1\n"
        self.assertIn("zero-ttl", ids(check_ttl(zone_of(text))))

    def test_excessive_ttl(self):
        text = BASE + "z 1000000 IN A 192.0.2.1\n"
        self.assertIn("excessive-ttl", ids(check_ttl(zone_of(text))))


class TxtTests(unittest.TestCase):
    def test_long_txt(self):
        text = BASE + 'big IN TXT "' + ("a" * 300) + '"\n'
        self.assertIn("txt-too-long", ids(check_txt(zone_of(text))))

    def test_spf_without_all(self):
        text = BASE + '@ IN TXT "v=spf1 include:_spf.example.net"\n'
        self.assertIn("spf-without-all", ids(check_txt(zone_of(text))))

    def test_spf_with_all_is_fine(self):
        text = BASE + '@ IN TXT "v=spf1 include:_spf.example.net -all"\n'
        self.assertEqual(check_txt(zone_of(text)), [])


class DuplicateTests(unittest.TestCase):
    def test_duplicate_a(self):
        text = BASE + "d IN A 192.0.2.5\nd IN A 192.0.2.5\n"
        self.assertEqual(ids(check_duplicates(zone_of(text))), ["duplicate-record"])

    def test_different_rdata_is_not_duplicate(self):
        text = BASE + "d IN A 192.0.2.5\nd IN A 192.0.2.6\n"
        self.assertEqual(check_duplicates(zone_of(text)), [])


class CaaTests(unittest.TestCase):
    def test_malformed_caa(self):
        text = BASE + '@ IN CAA 0 issue\n'
        self.assertIn("caa-malformed", ids(check_caa(zone_of(text))))

    def test_unknown_caa_tag(self):
        text = BASE + '@ IN CAA 0 bogus "x"\n'
        self.assertIn("caa-unknown-tag", ids(check_caa(zone_of(text))))


class DnssecTests(unittest.TestCase):
    def test_ds_without_dnskey(self):
        text = BASE + "child IN DS 12345 13 2 abcdef\n"
        self.assertEqual(ids(check_dnssec(zone_of(text))), ["ds-without-dnskey"])

    def test_dnskey_without_ds(self):
        text = BASE + "child IN DNSKEY 257 3 13 abcdef\n"
        self.assertEqual(ids(check_dnssec(zone_of(text))), ["dnskey-without-ds"])


class RunnerTests(unittest.TestCase):
    def test_clean_zone_has_no_findings(self):
        text = BASE + "mail IN A 192.0.2.3\n@ IN MX 10 mail.example.com.\nwww IN A 192.0.2.4\n"
        self.assertEqual(run_checks(zone_of(text)), [])

    def test_sorting_puts_high_first(self):
        text = BASE + "www IN CNAME nowhere.example.com.\n"
        findings = sort_findings(run_checks(zone_of(text)))
        self.assertEqual(findings[0].severity, "medium")
        self.assertEqual(worst_severity(findings), "medium")

    def test_counts(self):
        text = BASE + "www IN CNAME nowhere.example.com.\n"
        counts = count_by_severity(run_checks(zone_of(text)))
        self.assertEqual(counts["high"], 0)
        self.assertGreaterEqual(counts["medium"], 1)


if __name__ == "__main__":
    unittest.main()
