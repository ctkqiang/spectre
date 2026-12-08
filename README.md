# Spectre

**Offline-first Incident Response OSINT triage CLI.**

Spectre correlates an IP address against locally cached, keyless threat
intelligence: botnet C2 lists, compromised-host feeds, hijacked netblocks, Tor
exit nodes and aggregated blacklists — plus local MaxMind geolocation/ASN — and
gives you a verdict in **sub-millisecond** time.

* **Zero API keys.** Every data source is public and unauthenticated.
* **Offline by default.** `spectre triage <ip>` never opens a socket, so the
  IP you are investigating is never disclosed to a third party.
* **Live is opt-in.** RDAP, reverse DNS and Team Cymru ASN lookups run only
  with `--live`, and their answers are cached so they run once per IP.
* **Ruby 3.2+**, standard library plus two gems (`sqlite3`, `maxminddb`).

## Installation

```bash
git clone <this repo> && cd spectre
bundle install
ruby -Ilib exe/spectre --help      # or: bundle exec rake install
```

## Quick start

```bash
# 1. Download the free feeds into ./data/ir_osint.sqlite3 (needs network once)
spectre sync --all

# 2. Optional but recommended: local geolocation + ASN (disk only afterwards)
spectre geo download --type city
spectre geo download --type asn

# 3. Triage — offline, no packets leave your machine
spectre triage 35.210.235.16

# 4. Only when you explicitly want registry/DNS enrichment
spectre triage 8.8.8.8 --live
```

Example (offline):

```
  ╭─ SPECTRE TRIAGE ─────────────────────────────────────────────── ● OFFLINE ─╮
  │ Target   : 35.210.235.16                                                   │
  │ Verdict  : ✖ MALICIOUS                                                     │
  │ Score    : ██████████████████████  100/100                                 │
  ├────────────────────────────────────────────────────────────────────────────┤
  │ Public IPv4 • no network queries • 0.42 ms • 2026-12-08 01:30:00 UTC       │
  ╰────────────────────────────────────────────────────────────────────────────╯

  ▸ Assessment ─────────────────────────────────────────────────────────────────
    ▸ 4 feed hit(s) across 4 source(s) -> 100/100
    ▸ dominant source: et_compromised (+35)
    ▸ categories: hostile, scanner, aggregated

  ▸ Cached Feed Hits (4) ───────────────────────────────────────────────────────

    FEED            CATEGORY    WEIGHT  RAW  NOTE
    ─────────────────────────────────────────────────────────
    et_compromised  hostile        +35    -  et compromised
    cins            scanner        +25    -  cins badguy
    blocklist_de    scanner        +20    -  blocklist.de
    ipsum           aggregated     +21    6  6 blacklists
```

## Commands

| Command | Purpose |
| --- | --- |
| `spectre sync [--all\|--source a,b] [--with-kb] [--force]` | Fetch and normalize keyless feeds into SQLite |
| `spectre triage <ip\|url> [...] [--all-ips] [--live] [--refresh] [--compact] [--format json] [--fail-on malicious]` | Correlate IP(s) or URL(s) against the local cache (URLs are converted to IP) |
| `spectre resolve <url> [...] [--all] [--format json]` | Convert URL(s) or hostname(s) to IP address(es) |
| `spectre sources` | List sources, weights and last sync time |
| `spectre db stats\|feeds\|path\|reset --yes` | Inspect / maintain the local cache |
| `spectre geo status\|import\|download` | Manage local MaxMind `.mmdb` files |
| `spectre attack stats\|search\|show\|group` | Query the cached MITRE ATT&CK knowledge base |
| `spectre interactive` (or `-i` / `menu`) | Guided interactive terminal menu |

Global options: `--data-dir DIR` (default `./data`, env `SPECTRE_DATA_DIR`),
`--timeout N`, `--color` / `--no-color`, `-i`, `-v`, `-h`.

Exit codes: `0` success, `1` runtime error, `2` usage error. With
`--fail-on <low|suspicious|malicious>` a triage that reaches the threshold
exits `1`, which makes it usable in pipelines:

```bash
spectre triage --file ips.txt --format json --fail-on suspicious > report.json
```

## Data sources (all keyless)

| key | feed | kind | score weight |
| --- | --- | --- | --- |
| `feodo` | Feodo Tracker botnet C2 IPs (abuse.ch) | ip | 45 |
| `et_compromised` | Emerging Threats compromised hosts | ip | 35 |
| `spamhaus_drop` / `spamhaus_dropv6` | Spamhaus DROP hijacked netblocks | cidr | 30 |
| `cins` | CINS Score badguys | ip | 25 |
| `blocklist_de` | blocklist.de reported attackers | ip | 20 |
| `ipsum` | IPsum aggregated blacklists (count → bonus) | ip | 20 |
| `firehol_level1` | FireHOL level 1 netset | cidr | 15 |
| `tor_exit` | Tor exit nodes (anonymizer, not malicious) | ip | 12 |
| `mitre_attack` | MITRE ATT&CK Enterprise (STIX bundle) | stix | knowledge base |

`sync --all` fetches the indicator feeds; the ~50 MB ATT&CK bundle is pulled
explicitly with `sync --source mitre_attack` (or `--with-kb`).

## Scoring model

Every feed hit contributes its weight (IPsum adds a bounded bonus derived from
its blacklist count). Contributions are summed and capped at 100:

| score | verdict |
| --- | --- |
| ≥ 65 | `malicious` |
| 35–64 | `suspicious` |
| 12–34 | `low` |
| 1–11 | `clean` |
| 0 (no hits) | `unknown` |

Private/reserved addresses are never scored against external feeds and always
report `unknown`.

## Offline-first architecture

```
lib/spectre
├── application.rb        CLI entry point (OptionParser + dispatch)
├── config.rb             paths, timeouts, mirrors
├── commands/             sync · triage · db · geo · attack · sources
├── sources/              one class per keyless feed + STIX parser + registry
├── store/                SQLite schema, repositories, workspace
├── services/             HttpClient (offline guard) · DNS/RDAP/ASN · GeoIp
├── triage/               Engine (pipeline) + Scorer (verdicts)
├── report/               TextReport (ANSI) · JsonReport (machine readable)
└── models/               Indicator · Finding · GeoRecord · TriageResult · Verdict
```

Contract enforced by the code:

1. `Spectre::Services::HttpClient.new(offline: true)` raises
   `Spectre::OfflineError` on any request — a guard for embedding.
2. The triage engine only constructs an `HttpClient` inside `enrich_live`,
   which is reached exclusively when `--live` was passed
   (`test/offline_guard_test.rb` stubs `Net::HTTP.start` and asserts it is
   never called).
3. Feed bodies, `.mmdb` files and previous live answers all live under
   `./data`, so a second run of the same triage is fully local
   (measured: 0.2–1.4 ms warm).

```
data/
├── ir_osint.sqlite3      feeds · indicators · hits · enrichment cache · ATT&CK
├── mmdb/                 GeoLite2-City.mmdb, GeoLite2-ASN.mmdb
└── kb/                   enterprise-attack.json (only with --keep-kb)
```

## Development

```bash
rake test          # 48 tests, no network required
bin/console        # IRB with spectre loaded
```

## License

MIT — see `LICENSE.txt`. Geolocation databases keep their own upstream
licences (MaxMind GeoLite2 / db-ip); Spectre does not redistribute them.
