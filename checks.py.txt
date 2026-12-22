"""The checks zonelint runs over a parsed zone."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence

from .zone import NAME_TARGET_TYPES, Record, Zone, unquote

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}
SEVERITY_TAG = {"high": "HIGH", "medium": "MED", "low": "LOW"}

# Names that must never be used as a CNAME owner.
RESERVED_OWNERS = ("@",)

# Minimum values recommended for SOA timing fields (seconds).
SOA_MIN_REFRESH = 1200
SOA_MIN_RETRY = 180
SOA_MAX_EXPIRE = 2147483647


@dataclass(frozen=True)
class Finding:
    check: str
    severity: str
    message: str
    line: int
    owner: str = ""

    def as_dict(self) -> dict:
        return {
            "check": self.check,
            "severity": self.severity,
            "message": self.message,
            "line": self.line,
            "owner": self.owner,
        }


def _rank(severity: str) -> int:
    return SEVERITY_ORDER.get(severity, 0)


def check_soa(zone: Zone) -> List[Finding]:
    findings: List[Finding] = []
    soa_records = zone.of_type("SOA")
    if not soa_records:
        findings.append(
            Finding(
                check="missing-soa",
                severity="high",
                message="the zone has no SOA record, so it cannot be loaded as a primary zone",
                line=0,
                owner=zone.origin,
            )
        )
        return findings
    if len(soa_records) > 1:
        findings.append(
            Finding(
                check="multiple-soa",
                severity="high",
                message=f"{len(soa_records)} SOA records found; a zone must have exactly one",
                line=soa_records[1].line,
                owner=soa_records[1].owner,
            )
        )
    soa = soa_records[0]
    if soa.owner != zone.origin:
        findings.append(
            Finding(
                check="soa-owner-mismatch",
                severity="high",
                message=f"SOA owner is {soa.owner} but the zone origin is {zone.origin}",
                line=soa.line,
                owner=soa.owner,
            )
        )
    if len(soa.rdata) < 7:
        findings.append(
            Finding(
                check="soa-truncated",
                severity="high",
                message=f"SOA has {len(soa.rdata)} fields; it needs 7",
                line=soa.line,
                owner=soa.owner,
            )
        )
        return findings

    mname, rname = soa.rdata[0], soa.rdata[1]
    if mname == zone.origin or mname in (".",):
        findings.append(
            Finding(
                check="soa-mname-not-host",
                severity="medium",
                message=f"SOA MNAME is {mname}; it should name the primary nameserver, not the zone apex",
                line=soa.line,
                owner=soa.owner,
            )
        )
    if "@" in rname.split(".")[0] and not rname.startswith("@"):
        findings.append(
            Finding(
                check="soa-rname-raw-at",
                severity="low",
                message=f"SOA RNAME contains an unescaped @: {rname}",
                line=soa.line,
                owner=soa.owner,
            )
        )
    refresh, retry, expire, minimum = (int(x) for x in soa.rdata[3:7])
    if refresh < SOA_MIN_REFRESH:
        findings.append(
            Finding(
                check="soa-short-refresh",
                severity="low",
                message=f"SOA refresh is {refresh}s; below {SOA_MIN_REFRESH}s secondary servers will poll too often",
                line=soa.line,
                owner=soa.owner,
            )
        )
    if retry < SOA_MIN_RETRY:
        findings.append(
            Finding(
                check="soa-short-retry",
                severity="low",
                message=f"SOA retry is {retry}s; below {SOA_MIN_RETRY}s a failing primary is hammered",
                line=soa.line,
                owner=soa.owner,
            )
        )
    if retry >= refresh:
        findings.append(
            Finding(
                check="soa-retry-exceeds-refresh",
                severity="medium",
                message=f"SOA retry ({retry}s) is not shorter than refresh ({refresh}s)",
                line=soa.line,
                owner=soa.owner,
            )
        )
    if expire and refresh and expire <= refresh:
        findings.append(
            Finding(
                check="soa-expire-too-short",
                severity="medium",
                message=f"SOA expire ({expire}s) should be much longer than refresh ({refresh}s)",
                line=soa.line,
                owner=soa.owner,
            )
        )
    if expire > SOA_MAX_EXPIRE:
        findings.append(
            Finding(
                check="soa-expire-too-large",
                severity="low",
                message=f"SOA expire ({expire}s) exceeds the 32-bit field limit",
                line=soa.line,
                owner=soa.owner,
            )
        )
    if minimum > 86400:
        findings.append(
            Finding(
                check="soa-large-negative-ttl",
                severity="low",
                message=f"SOA minimum ({minimum}s) is over a day; negative caching will be very long",
                line=soa.line,
                owner=soa.owner,
            )
        )
    return findings


def check_ns(zone: Zone) -> List[Finding]:
    findings: List[Finding] = []
    apex_ns = [r for r in zone.of_type("NS") if r.owner == zone.origin]
    if not apex_ns:
        findings.append(
            Finding(
                check="missing-apex-ns",
                severity="high",
                message="the zone apex has no NS records",
                line=0,
                owner=zone.origin,
            )
        )
    if len(apex_ns) == 1:
        findings.append(
            Finding(
                check="single-apex-ns",
                severity="medium",
                message="only one apex NS record; there is no redundancy if it fails",
                line=apex_ns[0].line,
                owner=zone.origin,
            )
        )
    targets = {r.rdata[0] for r in apex_ns if r.rdata}
    if any(t in ("localhost.", "localhost") for t in targets):
        findings.append(
            Finding(
                check="ns-localhost",
                severity="high",
                message="an apex NS points at localhost",
                line=apex_ns[0].line,
                owner=zone.origin,
            )
        )
    return findings


def check_cnames(zone: Zone) -> List[Finding]:
    findings: List[Finding] = []
    by_owner = zone.by_owner()
    for owner, records in by_owner.items():
        cnames = [r for r in records if r.rtype == "CNAME"]
        if not cnames:
            continue
        if len(cnames) > 1:
            findings.append(
                Finding(
                    check="multiple-cname",
                    severity="high",
                    message=f"{len(cnames)} CNAME records on one owner; only one is allowed",
                    line=cnames[1].line,
                    owner=owner,
                )
            )
        others = [r for r in records if r.rtype != "CNAME"]
        if others:
            kinds = ", ".join(sorted({r.rtype for r in others}))
            findings.append(
                Finding(
                    check="cname-with-other-data",
                    severity="high",
                    message=f"CNAME coexists with {kinds}; a CNAME owner may hold no other data",
                    line=cnames[0].line,
                    owner=owner,
                )
            )
        if owner == zone.origin:
            findings.append(
                Finding(
                    check="cname-at-apex",
                    severity="high",
                    message="the zone apex is a CNAME, which breaks the SOA and NS records",
                    line=cnames[0].line,
                    owner=owner,
                )
            )
        target = cnames[0].target_name()
        if target and target == owner:
            findings.append(
                Finding(
                    check="cname-loop",
                    severity="high",
                    message="CNAME points at itself",
                    line=cnames[0].line,
                    owner=owner,
                )
            )
    findings.extend(_cname_chains(zone))
    return findings


def _cname_chains(zone: Zone) -> List[Finding]:
    """Follow CNAME chains inside the zone and report loops or long chains."""
    findings: List[Finding] = []
    first: Dict[str, Record] = {}
    for record in zone.of_type("CNAME"):
        first.setdefault(record.owner, record)

    for start, record in first.items():
        seen = [start]
        current = record.target_name()
        steps = 0
        while current in first:
            steps += 1
            if current in seen:
                findings.append(
                    Finding(
                        check="cname-loop",
                        severity="high",
                        message=f"CNAME chain loops: {' -> '.join(seen + [current])}",
                        line=record.line,
                        owner=start,
                    )
                )
                break
            seen.append(current)
            current = first[current].target_name()
        else:
            if steps >= 4:
                findings.append(
                    Finding(
                        check="cname-chain-too-long",
                        severity="low",
                        message=f"CNAME chain from {start} is {steps} hops long",
                        line=record.line,
                        owner=start,
                    )
                )
    return findings


def check_dangling_targets(zone: Zone) -> List[Finding]:
    """Report in-zone targets that no record defines."""
    findings: List[Finding] = []
    owners = zone.owners()
    for record in zone.records:
        if record.rtype not in NAME_TARGET_TYPES:
            continue
        target = record.target_name()
        if not target:
            continue
        if not target.endswith(zone.origin) and target != zone.origin:
            continue
        if target == ".":
            continue
        if target not in owners:
            findings.append(
                Finding(
                    check="dangling-target",
                    severity="medium",
                    message=f"{record.rtype} points at {target}, which has no record in this zone",
                    line=record.line,
                    owner=record.owner,
                )
            )
    return findings


def check_glue(zone: Zone) -> List[Finding]:
    """In-zone NS targets should have an A or AAAA record (glue)."""
    findings: List[Finding] = []
    by_owner = zone.by_owner()
    for record in zone.of_type("NS"):
        target = record.target_name()
        if not target or not target.endswith(zone.origin):
            continue
        records = by_owner.get(target, [])
        if not any(r.rtype in ("A", "AAAA") for r in records):
            findings.append(
                Finding(
                    check="missing-glue",
                    severity="medium",
                    message=f"in-zone NS target {target} has no A/AAAA record",
                    line=record.line,
                    owner=record.owner,
                )
            )
    return findings


def check_mx(zone: Zone) -> List[Finding]:
    findings: List[Finding] = []
    mx_records = zone.of_type("MX")
    for record in mx_records:
        if not record.rdata:
            findings.append(
                Finding(
                    check="mx-no-target",
                    severity="high",
                    message="MX record has no target",
                    line=record.line,
                    owner=record.owner,
                )
            )
            continue
        if record.rdata[0] == "0" and record.owner == zone.origin:
            pass
        if record.rdata[0] in (".", "0") and len(record.rdata) > 1 and record.rdata[1] == ".":
            findings.append(
                Finding(
                    check="mx-null-mx",
                    severity="low",
                    message="null MX (0 .) publishes this domain as not accepting mail",
                    line=record.line,
                    owner=record.owner,
                )
            )
    apex_mx = [r for r in mx_records if r.owner == zone.origin]
    if apex_mx:
        apex_cname = [r for r in zone.records if r.owner == zone.origin and r.rtype == "CNAME"]
        if apex_cname:
            findings.append(
                Finding(
                    check="mx-with-apex-cname",
                    severity="high",
                    message="apex has both MX and CNAME records",
                    line=apex_cname[0].line,
                    owner=zone.origin,
                )
            )
    return findings


def check_wildcards(zone: Zone) -> List[Finding]:
    findings: List[Finding] = []
    by_owner = zone.by_owner()
    for owner, records in by_owner.items():
        if not owner.startswith("*."):
            continue
        cnames = [r for r in records if r.rtype == "CNAME"]
        if cnames:
            findings.append(
                Finding(
                    check="wildcard-cname",
                    severity="medium",
                    message="a wildcard CNAME answers for every unmatched name; prefer an explicit A/AAAA or a shorter wildcard",
                    line=cnames[0].line,
                    owner=owner,
                )
            )
        if len({r.rtype for r in records}) > 1:
            findings.append(
                Finding(
                    check="wildcard-mixed-types",
                    severity="low",
                    message="the wildcard owner publishes several record types; every type is inherited by all unmatched names",
                    line=records[0].line,
                    owner=owner,
                )
            )
    return findings


def check_ttl(zone: Zone) -> List[Finding]:
    findings: List[Finding] = []
    ttls = [r.ttl for r in zone.records if r.ttl is not None]
    if not ttls:
        findings.append(
            Finding(
                check="no-ttl",
                severity="low",
                message="no TTL is set anywhere; add $TTL so every record has an explicit lifetime",
                line=0,
                owner=zone.origin,
            )
        )
        return findings
    for record in zone.records:
        if record.ttl is None:
            findings.append(
                Finding(
                    check="missing-ttl",
                    severity="low",
                    message=f"{record.rtype} record has no TTL and no $TTL default applies",
                    line=record.line,
                    owner=record.owner,
                )
            )
        elif record.ttl == 0:
            findings.append(
                Finding(
                    check="zero-ttl",
                    severity="low",
                    message=f"{record.rtype} record has TTL 0, so resolvers will not cache it",
                    line=record.line,
                    owner=record.owner,
                )
            )
        elif record.ttl > 604800:
            findings.append(
                Finding(
                    check="excessive-ttl",
                    severity="low",
                    message=f"{record.rtype} TTL is {record.ttl}s, longer than a week",
                    line=record.line,
                    owner=record.owner,
                )
            )
    return findings


def check_txt(zone: Zone) -> List[Finding]:
    findings: List[Finding] = []
    for record in zone.of_type("TXT"):
        joined = "".join(unquote(t) for t in record.rdata)
        if len(joined) > 255:
            findings.append(
                Finding(
                    check="txt-too-long",
                    severity="medium",
                    message=f"TXT rdata is {len(joined)} characters in one string; split it into 255-byte chunks",
                    line=record.line,
                    owner=record.owner,
                )
            )
        if record.owner == zone.origin and joined.lower().startswith("v=spf1") and "all" not in joined.lower():
            findings.append(
                Finding(
                    check="spf-without-all",
                    severity="medium",
                    message="SPF record has no 'all' mechanism, so it does not end the evaluation",
                    line=record.line,
                    owner=record.owner,
                )
            )
    return findings


def check_duplicates(zone: Zone) -> List[Finding]:
    findings: List[Finding] = []
    seen: Dict[tuple, Record] = {}
    for record in zone.records:
        key = (record.owner, record.rtype, record.rdata)
        if key in seen:
            findings.append(
                Finding(
                    check="duplicate-record",
                    severity="low",
                    message=f"identical {record.rtype} record already defined on line {seen[key].line}",
                    line=record.line,
                    owner=record.owner,
                )
            )
            continue
        seen[key] = record
    return findings


def check_caa(zone: Zone) -> List[Finding]:
    findings: List[Finding] = []
    caa = zone.of_type("CAA")
    for record in caa:
        if len(record.rdata) < 3:
            findings.append(
                Finding(
                    check="caa-malformed",
                    severity="medium",
                    message="CAA needs flags, tag and value",
                    line=record.line,
                    owner=record.owner,
                )
            )
            continue
        tag = record.rdata[1].lower()
        if tag not in ("issue", "issuewild", "iodef"):
            findings.append(
                Finding(
                    check="caa-unknown-tag",
                    severity="low",
                    message=f"CAA tag {tag!r} is not one of issue, issuewild, iodef",
                    line=record.line,
                    owner=record.owner,
                )
            )
    return findings


def check_dnssec(zone: Zone) -> List[Finding]:
    findings: List[Finding] = []
    has_ds = bool(zone.of_type("DS"))
    has_dnskey = bool(zone.of_type("DNSKEY"))
    if has_ds and not has_dnskey:
        findings.append(
            Finding(
                check="ds-without-dnskey",
                severity="high",
                message="DS records are published but the zone has no DNSKEY; the delegation is broken",
                line=zone.of_type("DS")[0].line,
                owner=zone.of_type("DS")[0].owner,
            )
        )
    if has_dnskey and not has_ds and zone.origin != ".":
        findings.append(
            Finding(
                check="dnskey-without-ds",
                severity="low",
                message="DNSKEY exists but no DS; the zone is signed but not chained to the parent",
                line=zone.of_type("DNSKEY")[0].line,
                owner=zone.of_type("DNSKEY")[0].owner,
            )
        )
    return findings


CHECKS = (
    check_soa,
    check_ns,
    check_cnames,
    check_dangling_targets,
    check_glue,
    check_mx,
    check_wildcards,
    check_ttl,
    check_txt,
    check_duplicates,
    check_caa,
    check_dnssec,
)

CHECK_IDS = (
    "missing-soa",
    "multiple-soa",
    "soa-owner-mismatch",
    "soa-truncated",
    "soa-mname-not-host",
    "soa-rname-raw-at",
    "soa-short-refresh",
    "soa-short-retry",
    "soa-retry-exceeds-refresh",
    "soa-expire-too-short",
    "soa-expire-too-large",
    "soa-large-negative-ttl",
    "missing-apex-ns",
    "single-apex-ns",
    "ns-localhost",
    "multiple-cname",
    "cname-with-other-data",
    "cname-at-apex",
    "cname-loop",
    "cname-chain-too-long",
    "dangling-target",
    "missing-glue",
    "mx-no-target",
    "mx-null-mx",
    "mx-with-apex-cname",
    "wildcard-cname",
    "wildcard-mixed-types",
    "no-ttl",
    "missing-ttl",
    "zero-ttl",
    "excessive-ttl",
    "txt-too-long",
    "spf-without-all",
    "duplicate-record",
    "caa-malformed",
    "caa-unknown-tag",
    "ds-without-dnskey",
    "dnskey-without-ds",
)


def run_checks(zone: Zone) -> List[Finding]:
    findings: List[Finding] = []
    for check in CHECKS:
        findings.extend(check(zone))
    return findings


def sort_findings(findings: Sequence[Finding]) -> List[Finding]:
    return sorted(findings, key=lambda f: (-_rank(f.severity), f.line, f.check))


def count_by_severity(findings: Sequence[Finding]) -> Dict[str, int]:
    counts = {"high": 0, "medium": 0, "low": 0}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return counts


def worst_severity(findings: Sequence[Finding]) -> Optional[str]:
    if not findings:
        return None
    return max((f.severity for f in findings), key=_rank)
