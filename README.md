# zonelint

Static linter for DNS zone files. Point it at a BIND-style zone file and it
reports the mistakes that make a zone fail to load, resolve wrongly, or lose
mail, before the file reaches a nameserver.

Standard library only, no network access, no dependency on `dnspython`.

## What it parses

RFC 1035 master-file syntax as it is actually written:

- `$ORIGIN` and `$TTL`, including several `$ORIGIN` changes in one file.
- Blank owner fields (the leading-whitespace continuation form).
- `@`, relative names and absolute names; everything is resolved to a
  lowercase fully qualified name.
- TTL in seconds or unit form (`1h`, `2h30m`, `1d`), class `IN`/`CH`/`HS`,
  in either order, or omitted.
- Parenthesised multi-line rdata, with comments stripped and quoted strings
  kept intact (including semicolons inside quotes).

## Checks

| Check | Severity | What it catches |
| --- | --- | --- |
| `missing-soa` | high | No SOA record at all. |
| `multiple-soa` | high | More than one SOA. |
| `soa-owner-mismatch` | high | SOA owner is not the zone origin. |
| `soa-truncated` | high | SOA with fewer than 7 fields. |
| `soa-mname-not-host` | medium | MNAME names the zone apex instead of the primary nameserver. |
| `soa-rname-raw-at` | low | Unescaped `@` in the RNAME mailbox. |
| `soa-short-refresh` | low | Refresh below 1200s. |
| `soa-short-retry` | low | Retry below 180s. |
| `soa-retry-exceeds-refresh` | medium | Retry is not shorter than refresh. |
| `soa-expire-too-short` | medium | Expire is not longer than refresh. |
| `soa-expire-too-large` | low | Expire exceeds the 32-bit field limit. |
| `soa-large-negative-ttl` | low | SOA minimum over a day, so negative caching is very long. |
| `missing-apex-ns` | high | No NS records at the apex. |
| `single-apex-ns` | medium | Only one apex NS, no redundancy. |
| `ns-localhost` | high | An apex NS points at `localhost`. |
| `multiple-cname` | high | Two CNAME records on one owner. |
| `cname-with-other-data` | high | A CNAME owner also holds A, MX, TXT, ... |
| `cname-at-apex` | high | The apex itself is a CNAME. |
| `cname-loop` | high | A CNAME points at itself, directly or through a chain. |
| `cname-chain-too-long` | low | A chain of four or more CNAMEs inside the zone. |
| `dangling-target` | medium | NS/CNAME/MX/PTR/SRV/DNAME points at an in-zone name with no record. |
| `missing-glue` | medium | An in-zone NS target has no A/AAAA record. |
| `mx-no-target` | high | MX without a target. |
| `mx-null-mx` | low | A null MX (`0 .`) publishes the domain as non-mail-accepting. |
| `mx-with-apex-cname` | high | The apex holds both MX and CNAME. |
| `wildcard-cname` | medium | A `*.` owner is a CNAME. |
| `wildcard-mixed-types` | low | A wildcard owner publishes several record types. |
| `no-ttl` | low | No TTL anywhere and no `$TTL`. |
| `missing-ttl` | low | A record has no TTL and no default applies. |
| `zero-ttl` | low | TTL 0, so resolvers will not cache. |
| `excessive-ttl` | low | TTL longer than a week. |
| `txt-too-long` | medium | One TXT string over 255 bytes. |
| `spf-without-all` | medium | An apex `v=spf1` record with no `all` mechanism. |
| `duplicate-record` | low | Identical owner/type/rdata defined twice. |
| `caa-malformed` | medium | CAA without flags, tag and value. |
| `caa-unknown-tag` | low | CAA tag outside `issue`, `issuewild`, `iodef`. |
| `ds-without-dnskey` | high | DS published but no DNSKEY, so the delegation is broken. |
| `dnskey-without-ds` | low | DNSKEY with no DS, so the chain to the parent is missing. |

## Install

```console
$ pip install .
```

or run it from the source tree:

```console
$ PYTHONPATH=src python3 -m zonelint --help
```

## Usage

```console
$ zonelint zones/example.com.zone
$ zonelint zone.db --origin example.com.
$ zonelint zone.db --format json
$ zonelint zone.db --fail-on medium
$ cat zone.db | zonelint -
$ zonelint --list-checks
```

Options:

- `--origin NAME` — zone origin. Taken from the file's first `$ORIGIN` when
  present; required otherwise.
- `--format text|json` — default `text`.
- `--fail-on low|medium|high|never` — lowest severity that makes the exit
  code 1. Default `high`, so a dangling target alone does not break a pipeline.
- `--list-checks` — print every check id and exit.

Exit codes: `0` clean or below threshold, `1` a finding at or above the
threshold, `2` unreadable file or no origin.

## Example

`examples/broken.zone`:

```
$ORIGIN example.com.
$TTL 3600
@   IN SOA example.com. hostmaster.example.com. (
        2024010101 300 600 3600 300 )
    IN NS  ns1.example.com.
@   IN CNAME example.net.
    IN MX  10 mail.example.com.
ns1 IN A   192.0.2.1
www IN CNAME example.com.
www IN A   192.0.2.4
shop IN CNAME missing.example.com.
*.example.com. IN CNAME example.com.
@   IN TXT "v=spf1 include:_spf.example.net"
```

```console
$ PYTHONPATH=src python3 -m zonelint examples/broken.zone
```

```
  HIGH line 6    cname-at-apex  example.com.
       the zone apex is a CNAME, which breaks the SOA and NS records
  HIGH line 6    cname-with-other-data  example.com.
       CNAME coexists with MX, NS, SOA, TXT; a CNAME owner may hold no other data
  HIGH line 6    mx-with-apex-cname  example.com.
       apex has both MX and CNAME records
  HIGH line 9    cname-with-other-data  www.example.com.
       CNAME coexists with A; a CNAME owner may hold no other data
  MED  line 3    soa-mname-not-host  example.com.
       SOA MNAME is example.com.; it should name the primary nameserver, not the zone apex
  MED  line 3    soa-retry-exceeds-refresh  example.com.
       SOA retry (600s) is not shorter than refresh (300s)
  MED  line 5    single-apex-ns  example.com.
       only one apex NS; there is no redundancy if it fails
  MED  line 7    dangling-target  example.com.
       MX points at mail.example.com., which has no record in this zone
  MED  line 11   dangling-target  shop.example.com.
       CNAME points at missing.example.com., which has no record in this zone
  MED  line 12   wildcard-cname  *.example.com.
       a wildcard CNAME answers for every unmatched name; prefer an explicit A/AAAA or a shorter wildcard
  MED  line 13   spf-without-all  example.com.
       SPF record has no 'all' mechanism, so it does not end the evaluation
  LOW  line 3    soa-short-refresh  example.com.
       SOA refresh is 300s; below 1200s secondary servers will poll too often

summary: 4 high, 7 medium, 1 low in example.com.
```

Exit code for that run is `1`.

JSON output:

```console
$ PYTHONPATH=src python3 -m zonelint examples/broken.zone --format json
```

```json
{
  "origin": "example.com.",
  "records": 10,
  "summary": {
    "high": 4,
    "medium": 7,
    "low": 1
  },
  "findings": [
    {
      "check": "cname-at-apex",
      "severity": "high",
      ...
```

## In CI

```console
$ pip install .
$ zonelint zones/*.zone --fail-on high
```

## What it does not do

- It does not resolve queries. `dangling-target` and `missing-glue` only see
  names inside the zone being linted; an out-of-zone target is not checked.
- It does not validate DNSSEC signatures or key material, only whether DS and
  DNSKEY records are both present.
- It does not read `named.conf`, catalog zones or dynamic-journal state.
- It is not a zone compiler. Anything it cannot tokenise is reported on stderr
  and skipped rather than guessed at.

## Layout

```
src/zonelint/
  zone.py     tokeniser, master-file parser, Record/Zone model
  checks.py   the checks, severity ordering, runners
  report.py   text and JSON rendering
  cli.py      argument parsing and exit codes
tests/
  test_zone.py  test_checks.py  test_cli.py
examples/
  broken.zone
```

## Development

```console
$ PYTHONPATH=src python3 -m unittest discover -s tests
```

## License

MIT. See `LICENSE`.
