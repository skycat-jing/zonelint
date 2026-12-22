"""Zone file parsing.

This module understands the subset of RFC 1035 master-file syntax that a
reviewer needs to reason about a zone: directives (``$ORIGIN``, ``$TTL``),
blank-owner inheritance, ``@``, relative and absolute names, TTL/class
inference, parentheses for multi-line rdata, and quoted strings.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

KNOWN_TYPES = {
    "A",
    "AAAA",
    "NS",
    "CNAME",
    "SOA",
    "MX",
    "TXT",
    "PTR",
    "SRV",
    "CAA",
    "NAPTR",
    "DS",
    "DNSKEY",
    "RRSIG",
    "NSEC",
    "NSEC3",
    "NSEC3PARAM",
    "TLSA",
    "SSHFP",
    "SPF",
    "LOC",
    "HINFO",
    "DNAME",
    "SVCB",
    "HTTPS",
}

CLASSES = {"IN", "CH", "HS", "CS"}

# Types that carry a domain name as (part of) their rdata.
NAME_TARGET_TYPES = {"NS", "CNAME", "MX", "PTR", "SRV", "DNAME"}


@dataclass(frozen=True)
class Record:
    owner: str
    ttl: Optional[int]
    rtype: str
    rdata: Tuple[str, ...]
    line: int
    raw: str

    @property
    def label(self) -> str:
        return f"{self.owner} {self.rtype}"

    def target_name(self) -> Optional[str]:
        """The domain name this record points at, if it has exactly one."""
        if self.rtype == "MX" and len(self.rdata) >= 2:
            return self.rdata[1]
        if self.rtype == "SRV" and len(self.rdata) >= 4:
            return self.rdata[3]
        if self.rtype in ("NS", "CNAME", "PTR", "DNAME") and self.rdata:
            return self.rdata[0]
        return None


@dataclass
class Zone:
    origin: str
    records: List[Record] = field(default_factory=list)
    default_ttl: Optional[int] = None
    errors: List[Tuple[int, str]] = field(default_factory=list)

    def by_owner(self) -> Dict[str, List[Record]]:
        out: Dict[str, List[Record]] = {}
        for record in self.records:
            out.setdefault(record.owner, []).append(record)
        return out

    def owners(self) -> set:
        return {r.owner for r in self.records}

    def of_type(self, rtype: str) -> List[Record]:
        return [r for r in self.records if r.rtype == rtype]


def normalize_name(name: str, origin: str) -> str:
    """Return an absolute, lowercase name with a trailing dot."""
    if name in ("", "@"):
        return origin
    if name.endswith("."):
        return name.lower()
    return f"{name}.{origin}".lower()


def parse_ttl(token: str) -> Optional[int]:
    """Parse a TTL such as ``3600``, ``1h``, ``2h30m`` or ``1d``."""
    if token.isdigit():
        return int(token)
    match = re.fullmatch(r"(?i)((?:\d+[wdhms])+)", token)
    if not match:
        return None
    units = {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}
    total = 0
    for value, unit in re.findall(r"(?i)(\d+)([wdhms])", token):
        total += int(value) * units[unit.lower()]
    return total


def _tokenize_line(text: str) -> List[str]:
    """Split one logical line into tokens, honouring quoted strings."""
    tokens: List[str] = []
    current = ""
    quote = None
    for char in text:
        if quote:
            if char == quote:
                tokens.append(f"{quote}{current}{quote}")
                current = ""
                quote = None
            else:
                current += char
            continue
        if char in ('"', "'"):
            quote = char
            continue
        if char.isspace():
            if current:
                tokens.append(current)
                current = ""
            continue
        if char == ";":
            break
        current += char
    if current:
        tokens.append(current)
    return tokens


def logical_lines(text: str) -> List[Tuple[int, str, bool]]:
    """Yield (line number, content, owner_was_blank) with parentheses joined."""
    out: List[Tuple[int, str, bool]] = []
    depth = 0
    buffer = ""
    start = 0
    blank_owner = False

    for number, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.rstrip()
        if depth == 0:
            if not stripped.strip() or stripped.lstrip().startswith(";"):
                continue
            start = number
            blank_owner = bool(stripped[:1].isspace())
        buffer += " " + stripped
        depth += stripped.count("(") - stripped.count(")")
        if depth <= 0:
            depth = 0
            content = _strip_comment(buffer.replace("(", " ").replace(")", " "))
            out.append((start, content.strip(), blank_owner))
            buffer = ""
    if buffer.strip():
        out.append((start, _strip_comment(buffer).strip(), blank_owner))
    return out


def _strip_comment(text: str) -> str:
    """Drop a ``;`` comment, ignoring semicolons inside quoted strings."""
    quote = None
    for index, char in enumerate(text):
        if quote:
            if char == quote:
                quote = None
            continue
        if char in ('"', "'"):
            quote = char
            continue
        if char == ";":
            return text[:index]
    return text


def parse_zone(text: str, origin: str) -> Zone:
    zone = Zone(origin=origin)
    origin = origin.lower()
    last_owner = origin
    last_ttl: Optional[int] = None

    for number, content, blank_owner in logical_lines(text):
        tokens = _tokenize_line(content)
        if not tokens:
            continue

        if tokens[0].upper() == "$ORIGIN" and len(tokens) >= 2:
            origin = normalize_name(tokens[1], origin)
            zone.origin = origin
            last_owner = origin
            continue
        if tokens[0].upper() == "$TTL" and len(tokens) >= 2:
            ttl = parse_ttl(tokens[1])
            if ttl is None:
                zone.errors.append((number, f"cannot parse $TTL value {tokens[1]!r}"))
            else:
                zone.default_ttl = ttl
            continue
        if tokens[0].startswith("$"):
            continue

        index = 0
        if blank_owner:
            owner = last_owner
        else:
            owner = normalize_name(tokens[0], origin)
            last_owner = owner
            index = 1

        ttl = None
        rtype = None
        while index < len(tokens):
            token = tokens[index]
            upper = token.upper()
            parsed_ttl = parse_ttl(token)
            if ttl is None and parsed_ttl is not None and rtype is None:
                ttl = parsed_ttl
                index += 1
                continue
            if upper in CLASSES and rtype is None:
                index += 1
                continue
            if upper in KNOWN_TYPES:
                rtype = upper
                index += 1
                break
            zone.errors.append((number, f"unknown record type or stray token {token!r}"))
            rtype = None
            break

        if rtype is None:
            continue

        rdata_tokens = tokens[index:]
        rdata = _normalize_rdata(rtype, rdata_tokens, origin)
        effective_ttl = ttl if ttl is not None else zone.default_ttl
        if effective_ttl is None:
            effective_ttl = last_ttl
        else:
            last_ttl = effective_ttl

        zone.records.append(
            Record(
                owner=owner,
                ttl=effective_ttl,
                rtype=rtype,
                rdata=tuple(rdata),
                line=number,
                raw=content,
            )
        )
    return zone


def _normalize_rdata(rtype: str, tokens: Sequence[str], origin: str) -> List[str]:
    out = list(tokens)
    if rtype == "SOA" and len(out) >= 2:
        out[0] = normalize_name(out[0], origin)
        out[1] = normalize_name(out[1], origin)
        for i in range(2, min(7, len(out))):
            ttl = parse_ttl(out[i])
            if ttl is not None:
                out[i] = str(ttl)
        return out
    if rtype in ("MX", "SRV") and out:
        # Last token is the target name.
        out[-1] = normalize_name(out[-1], origin)
        return out
    if rtype in ("NS", "CNAME", "PTR", "DNAME") and out:
        out[0] = normalize_name(out[0], origin)
        return out
    return out


def is_quoted(token: str) -> bool:
    return len(token) >= 2 and token[0] == token[-1] and token[0] in ('"', "'")


def unquote(token: str) -> str:
    return token[1:-1] if is_quoted(token) else token
