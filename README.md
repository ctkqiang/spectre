# Spectre

[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE.txt) [![Ruby](https://img.shields.io/badge/ruby-3.2%2B-e0115f)](#requirements) [![Tests](https://img.shields.io/badge/tests-104%20passing-brightgreen)](#building-and-testing) [![Offline](https://img.shields.io/badge/triage-offline%20by%20default-2ea44f)](#offline-first-architecture) [![Console](https://img.shields.io/badge/console-red%20team%20ops-b30000)](#red-team-console-ui--tui)

**Offline-first Incident Response OSINT triage CLI.**

Spectre correlates IPs, URLs, domains, file hashes (`MD5`/`SHA1`/`SHA256`),
JA3 fingerprints, CVEs (CISA KEV), and URI paths against locally cached, keyless
threat intelligence: botnet C2 lists, compromised-host feeds, hijacked netblocks,
Tor exit nodes, phishing feeds, and aggregated blacklists — plus local MaxMind
geolocation/ASN, benign cloud/CDN context, and MITRE ATT&CK mapping — and gives
you a verdict in **sub-millisecond** time.

* **Zero API keys.** Every data source is public and unauthenticated.
* **Offline by default.** `spectre triage <ip>` never opens a socket, so the
  IP you are investigating is never disclosed to a third party.
* **Live is opt-in.** RDAP, reverse DNS and Team Cymru ASN lookups run only
  with `--live`, and their answers are cached so they run once per IP.
* **Ruby 3.2+**, standard library plus three gems (`sqlite3`, `maxminddb`, `csv`).
* **Red-team console UI.** Every human-facing command, `--help`, and the
  interactive TUI are dressed as a black-and-red ops console — block-letter
  banner, blood-red chrome, ops capability strip — with verdict colours kept
  semantic so `malicious` never reads as decoration.

## Overview

> **Offline by default — no API keys, no telemetry.** spectre is not a replacement for a SIEM, MISP, or a full threat-intel platform. It is a single-binary triage companion for the first five minutes of an incident: you have an IP, you want a defensible verdict *now*, and you do not want to hand the IP you are investigating to a third-party API while doing it.

spectre syncs public, keyless threat feeds (botnet C2 lists, compromised-host feeds, hijacked netblocks, Tor exits, phishing feeds, aggregated blacklists) into a local SQLite cache, optionally pairs them with local MaxMind geolocation/ASN `.mmdb` files, and scores an IP against that cache in **sub-millisecond** time. Every query path after the initial `sync` is disk-only; network enrichment (RDAP, reverse PTR, Team Cymru ASN) exists but is opt-in behind `--live`, and its answers are cached so each IP is disclosed at most once.

```
sync (network, once)                          triage (disk only)
+-------------------------------+             +--------------------------------+
| 36 keyless feeds + ATT&CK STIX|             | spectre triage <ip>            |
|   |                           |             |   |                            |
|   v                           |             |   v                            |
| HttpClient (ETag / 304)       |             | Indicator range scan           |
|   |                           |   ./data/   |   (idx_indicators_v4, ~0.6ms)  |
|   v                           |============>| Scorer (weights -> verdict)    |
| SQLite ./data/ir_osint.sqlite3|             | GeoIp (local .mmdb, optional)  |
| mmdb/ GeoLite2 City + ASN     |             |   |                            |
| enrichment cache (PTR/RDAP)   |             |   v                            |
+-------------------------------+             | Text / JSON report             |
        ^                                     +--------------------------------+
        | --live (opt-in, cached)                        ^
        +---- RDAP · reverse PTR · Team Cymru ASN -------+
             (only when --live is passed; never offline)
```

## Intended Use & Scope

- **Incident response triage, not continuous monitoring**: spectre answers "what do the public lists say about this IP" for one IP or a file of IPs during an investigation. It does not stream feeds, alert, or correlate events over time — that is a SIEM's job.

- **Offline by design, live by choice**: an offline triage never opens a socket, so the investigated IP is never disclosed to abuse.ch, Team Cymru, RDAP registries, or anyone else. `--live` is an explicit, per-run decision; its answers are written to the local enrichment cache so repeat runs stay local. Use `--refresh` only when you deliberately want to re-query.

- **Zero API keys**: every source is public and unauthenticated. There are no tokens to rotate, no accounts to create, and nothing that stops working when a vendor changes its pricing.

- **Who it is for**: IR/DFIR analysts, detection engineers, and bug-bounty/red-team operators who need a fast, private first-pass verdict on an IP before committing to heavier tooling.

- **Non-destructive by construction**: spectre only ever reads public feeds and reads/writes its own `./data` directory. It never probes, scans, or contacts the investigated host.

## Requirements

- **Ruby**: 3.2+ (developed against 3.4.5).
- **Gems**: `sqlite3` (~> 1.7, tested with 2.10), `maxminddb` (~> 0.1) and `csv` (~> 3.0, a bundled gem since Ruby 3.4) — everything else is standard library (`ipaddr`, `resolv`, `net/http`, `optparse`, `zlib`).
- **Disk & network**: ~50 MiB for the SQLite cache after `sync --all`, ~58 MiB for the optional `.mmdb` pair, and one-time network access for `spectre sync` / `spectre geo download`.

## Installation

### From source

```bash
git clone https://github.com/johnmelodyme/spectre.git
cd spectre
bundle install
ruby -Ilib exe/spectre --help
```

### As a gem

```bash
gem build spectre.gemspec
gem install ./spectre-0.1.0.gem
spectre --help
```

Or, from a checkout: `bundle exec rake install`.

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

Colour, box-drawing glyphs and the ASCII banner appear only on a real terminal — pipes, `NO_COLOR` and `--no-color` get the same layout as clean text.

## Red Team console (UI & TUI)

Everything spectre prints for humans is dressed as a red-team ops console: a block-letter `SPECTRE` banner, blood-red panel chrome and section rules, a `[0 API KEYS] [NO TELEMETRY] [NO SOCKETS UNLESS --live]` capability strip, and red `⚑ [1]…⚑ [8]` menu keys. Verdict and status colours stay semantic — `malicious` is white-on-red, `suspicious` amber, `clean` green, `OFFLINE` red — so the theme never disguises what a result actually means.

Launch the guided workspace with any of:

```bash
spectre interactive   # aliases: tui, menu
spectre -i
```

```
  ▄▄▄▄ ▄▄▄▄ ▄▄▄▄ ▄▄▄▄ ▄▄▄▄ ▄▄▄▄ ▄▄▄▄
  █    █  █ █    █     ▄█  █  █ █
  ▄▄▄▄ ▄▄▄▄ ▄▄▄▄ █     ▄█  ▄▄▄▄ ▄▄▄▄
     █ █    █    █     ▄█  █ ▄  █
  ▄▄▄▄ █    ▄▄▄▄ ▄▄▄▄  ▄█  █  █ ▄▄▄▄
  ☠ SPECTRE  v0.1.0   RED TEAM OPS
  offline-first incident response OSINT triage
  [0 API KEYS] [NO TELEMETRY] [NO SOCKETS UNLESS --live]
  ──────────────────────────────────────────────────────────────────────────────

  ⚑ RED TEAM OPS — offline by default; no packet leaves this box unless you pass --live.

  ╭─ RED TEAM // INTERACTIVE MODE ───────────────────────────────── ● OFFLINE ─╮
  │ Cache   : ✔ 152,722 IPs + 0 IOCs (10 feeds)                                │
  │ GeoIP   : ✔ City + ASN ready                                               │
  │ ATT&CK  : ✔ 867 techniques                                                 │
  │ IR      : ○ 0 cases • 0 watched • 0 allowlisted                            │
  ╰────────────────────────────────────────────────────────────────────────────╯

    ⚑ [1] Triage IOC (offline)     IP, URL, domain, hash, JA3, CVE, or URI path
    ⚑ [2] Triage IOC (--live)      opt-in RDAP / PTR / ASN / DNS / TLS / RPKI
    ⚑ [3] Threat Hunt / Sweep      extract IOCs from file/text or sweep CIDR/ASN
    ⚑ [4] Search Intel & KBs       CISA KEV/CVEs, MITRE ATT&CK, or feed catalog
    ⚑ [5] Cases & Retro-Hunt       manage incident cases, watchlist, and retro-hunt
    ⚑ [6] Sync threat feeds        download keyless OSINT feeds (all or by group)
    ⚑ [7] Health, Sources & DB     cache stats, allowlist, custom feeds, doctor
    ⚑ [8] Offline GeoIP status     check or download MaxMind .mmdb files
    ⚑ [0] Exit                     quit interactive mode

    ❯ red-team console ready — enter a number, or paste any IOC

  ❯ Choose [0-8] or type any IOC (IP/URL/domain/hash/CVE) to triage: 
```

Theme controls, all global:

| Control | Effect |
| --- | --- |
| `--color` / `--no-color` | Force or strip ANSI colours for one run |
| `NO_COLOR` (any value), `TERM=dumb` | Disable colour everywhere |
| Piped / redirected output | Always plain text, byte-identical layout |
| Real terminal, ≥ 60 columns | Block-letter banner drawn above the header |
| `--no-color` on a real terminal | Banner stays (it is ASCII art), colours go |

The same chrome applies to `spectre --help`, `triage`, `sync`, `db`, `geo`, `attack` and every other human-facing command; the interactive console re-prints its status panel on every loop, so cache/GeoIP/ATT&CK state is always on screen.

## Key Features

- **Sub-millisecond offline triage**: an indexed SQLite range scan (`idx_indicators_v4`) matches plain IPs and CIDRs — IPv4 and IPv6 — in ~0.6 ms over a 152k-indicator cache; a warm `engine.call` measures 0.5–1 ms.

- **Opt-in live enrichment with a local cache**: RDAP, reverse PTR, and Team Cymru origin-ASN lookups run only with `--live`, are written to the enrichment table, and satisfy subsequent `--live` runs without a socket — the investigated IP is disclosed at most once per IP.

- **Block-page-safe sync**: conditional requests (ETag / If-Modified-Since) skip unchanged feeds, and a 200 response that parses to zero indicators fails *before* touching the cache, so an upstream block page or format change can never wipe a good local copy.

- **Ordered verdicts with explainable scoring**: weighted feed contributions (capped at 100) map to `clean` / `unknown` / `low` / `suspicious` / `malicious`, and every verdict lists the feeds, weights, and reasoning behind it.

- **MITRE ATT&CK knowledge base**: the Enterprise STIX bundle is ingested into SQLite (`spectre sync --source mitre_attack`) and queryable offline — `attack search`, `attack show T1486`, `attack group G0016`, with CVE references and technique↔group mappings.

- **Machine-readable output**: `--format json` emits a versioned `spectre.triage.v1` document (single target) or an array (multi-target), and `--fail-on <low|suspicious|malicious>` turns a verdict into a non-zero exit code for CI.

## Usage

`spectre --help` (or `spectre -h`) prints the full capability strip — banner,
commands, global options, and quick start:

```
  ▄▄▄▄ ▄▄▄▄ ▄▄▄▄ ▄▄▄▄ ▄▄▄▄ ▄▄▄▄ ▄▄▄▄
  █    █  █ █    █     ▄█  █  █ █
  ▄▄▄▄ ▄▄▄▄ ▄▄▄▄ █     ▄█  ▄▄▄▄ ▄▄▄▄
     █ █    █    █     ▄█  █ ▄  █
  ▄▄▄▄ █    ▄▄▄▄ ▄▄▄▄  ▄█  █  █ ▄▄▄▄
  ☠ SPECTRE  v0.1.0   RED TEAM OPS
  offline-first incident response OSINT triage
  [0 API KEYS] [NO TELEMETRY] [NO SOCKETS UNLESS --live]
  ──────────────────────────────────────────────────────────────────────────────────────

  Usage: spectre [global options] <command> [command options]

  ▸ Commands ───────────────────────────────────────────────────────────────────────────

    triage        Correlate IP, URL, domain, hash, JA3, CVE, or file offline (--live to enrich)
    hunt          Extract, refang, and bulk-triage IOCs from logs/files/stdin
    sweep         Sweep a CIDR subnet or ASN against the local threat cache
    email         Offline phishing triage of an .eml file (headers, links, attachments)
    log           Correlate Zeek TSV/JSON or Suricata eve.json logs offline
    resolve       Convert URL(s) or hostname(s) to IP address(es)
    cve           Query CISA KEV & CVE catalog (lookup, search, --ransomware)
    catalog       Search synced OSINT threat intel feed directories
    allowlist     Manage known-good allowlist entries (add|remove|list|check)
    feeds         Manage/import custom & private threat feeds (TXT/CSV/JSON/STIX/MISP)
    case          Incident case workspaces (new|list|show|add|note|tag|export)
    watch         Manage watchlist indicators for ongoing retro-hunting
    retrohunt     Re-evaluate watched IOCs and alert on escalations
    timeline      Show feed history and verdict/score transitions for an IOC
    export-rules  Generate Sigma, YARA, Suricata, SPL, KQL, iptables, or nftables rules
    defang        Defang URLs/domains/IPs safely (companion: `refang`)
    sync          Fetch keyless/custom feeds into SQLite (--concurrency, --quiet)
    sources       List available data sources and their sync state
    doctor        Run offline diagnostics on DB, feeds, GeoIP, and ATT&CK KB
    serve         Start loopback offline JSON REST API or stdio MCP server (--mcp)
    db            Inspect or reset the local cache (stats|feeds|reset|path)
    geo           Manage local MaxMind .mmdb databases (status|import|download)
    attack        Query the cached MITRE ATT&CK knowledge base
    interactive   Red-team ops console: guided interactive IR workspace (aliases: tui, menu)

  ▸ Global Options ─────────────────────────────────────────────────────────────────────

    --data-dir DIR      Cache directory (default ./data, env SPECTRE_DATA_DIR)
    --timeout N         Network timeout in seconds (default 10)
    --color             Force ANSI colours (or --no-color to disable)
    -i, --interactive   Launch the red-team ops console
    -v, --version       Print version
    -h, --help          Show this help

  ▸ Quick Start ────────────────────────────────────────────────────────────────────────

    $ spectre sync --all              # Download keyless threat feeds once
    $ spectre triage 1.2.3.4          # Offline triage (zero packets leave your machine)
    $ spectre triage 8.8.8.8 --live   # Opt into live RDAP / PTR / ASN lookups
    $ spectre interactive             # Red-team ops console (aliases: tui, menu, -i)
```

Per-command flags live under [`spectre <command> --help`](#commands).

## Commands

| Command | Purpose |
| --- | --- |
| `spectre sync [--all\|--source a,b\|--group g] [--concurrency N] [--quiet] [--with-kb] [--with-custom] [--force]` | Fetch keyless & custom feeds into SQLite (runs watchlist retro-hunt automatically) |
| `spectre triage <target> [...] [--type T] [--hash-file PATH] [--no-resolve] [--all-ips] [--live] [--refresh] [--case KEY] [--defang] [--compact] [--format text\|json\|markdown\|csv\|html\|stix\|sarif] [--fail-on VERDICT]` | Correlate IP, URL, domain, hash, JA3, CVE, URI path, or local file offline |
| `spectre hunt [file ...] [--stdin] [--only-hits] [--min-verdict V] [--defang] [--case KEY] [--format ...]` | Extract, refang, deduplicate, and bulk-triage IOCs from logs, notes, or stdin |
| `spectre sweep <cidr\|ASnumber> [...] [--limit N] [--format text\|json]` | Sweep an entire IPv4/IPv6 CIDR subnet or cached ASN against local threat intel |
| `spectre email <file.eml> [--defang] [--case KEY] [--format text\|json]` | Offline phishing triage of `.eml` headers (SPF/DKIM/DMARC, hops), URLs & attachment hashes |
| `spectre log <file> [--type auto\|zeek\|suricata] [--only-hits] [--defang] [--format text\|json]` | Correlate Zeek TSV/JSON (`conn`/`dns`/`ssl`/`http`) and Suricata `eve.json` logs offline |
| `spectre cve <CVE-ID\|search <term>\|list> [--ransomware] [--vendor NAME]` | Query the local CISA KEV / CVE catalog with ATT&CK cross-linking |
| `spectre catalog [list\|search <term>]` | Search synced open-source threat intel feed directories |
| `spectre allowlist add\|remove\|list\|check <value> [--reason TEXT]` | Suppress known-good corporate IPs, CIDRs, domains, or hashes |
| `spectre feeds add\|import\|list\|remove <key> <url-or-file> [--format txt\|csv\|json\|stix\|misp]` | Register or import custom & private threat feeds with custom weights |
| `spectre case new\|list\|show\|add\|note\|tag\|status\|close\|export <KEY>` | Incident case workspaces with notes, tags, and Markdown/JSON/HTML dossier export |
| `spectre watch add\|remove\|list <target> [--label TEXT]` | Save indicators to the retro-hunt watchlist |
| `spectre retrohunt [--fail-on-escalation] [--format text\|json]` | Re-evaluate watched indicators and alert on newly surfaced hits or escalations |
| `spectre timeline <target> [--format text\|json]` | Show feed observation windows (`first_seen`/`last_seen`) and verdict/score transitions |
| `spectre export-rules [targets...] [--case KEY] --format sigma\|yara\|suricata\|spl\|kql\|iptables\|nftables` | Generate ready-to-deploy SIEM, IDS, YARA, and firewall rules |
| `spectre defang` / `spectre refang` | Safely defang (`hxxps://`, `[.]`) or refang indicators via args or stdin |
| `spectre resolve <url> [...] [--all] [--format json]` | Convert URL(s) or hostname(s) to IP address(es) |
| `spectre doctor [--format text\|json]` | Run offline diagnostics on SQLite integrity, stale/failing feeds, GeoIP, and ATT&CK KB |
| `spectre serve [--host 127.0.0.1] [--port 7777] [--mcp]` | Start loopback offline JSON REST API or stdio MCP server (`--mcp`) |
| `spectre sources` | List sources, weights and last sync time |
| `spectre db stats\|feeds\|path\|reset --yes` | Inspect / maintain the local cache (including per-type IOC breakdown) |
| `spectre geo status\|import\|download` | Manage local MaxMind `.mmdb` files |
| `spectre attack stats\|search\|show\|group` | Query the cached MITRE ATT&CK knowledge base |
| `spectre interactive` (aliases: `tui`, `menu`, `-i`) | Guided red-team ops console (see [Red Team console](#red-team-console-ui--tui)) |

Global options: `--data-dir DIR` (default `./data`, env `SPECTRE_DATA_DIR`),
`--timeout N`, `--color` / `--no-color`, `-i`, `-v`, `-h`.

Exit codes: `0` success, `1` runtime error, `2` usage error. With
`--fail-on <low|suspicious|malicious>` a triage that reaches the threshold
exits `1`, which makes it usable in pipelines:

```bash
spectre triage --file ips.txt --format json --fail-on suspicious > report.json
```

## Data sources (all keyless)

Spectre includes 36 keyless sources organized by category (run `spectre sources` or `spectre sync --list` for full URLs and sync status):

### Multi-Type Aggregators
| key | feed | format | IOC types | frequency | weight |
| --- | --- | --- | --- | --- | --- |
| `ipsum` | IPsum Aggregated Feeds | TXT | IP | Daily | 20 |
| `tweetfeed_24h` | TweetFeed (24h) | CSV | IP, Domain, URL, SHA256, MD5 | 15 mins | 20 |
| `tweetfeed_7d` | TweetFeed (7d) | CSV | IP, Domain, URL, SHA256, MD5 | 15 mins | 18 |
| `tweetfeed_30d` | TweetFeed (30d) | CSV | IP, Domain, URL, SHA256, MD5 | 15 mins | 15 |
| `malwarebazaar_recent` | abuse.ch MalwareBazaar Recent | TXT | SHA256 | Hourly | 40 |
| `threatfox_recent` | abuse.ch ThreatFox Recent | CSV | SHA256 | Hourly | 40 |
| `sslbl_ip` | abuse.ch SSLBL IP Blacklist | CSV | IP | 15 mins | 40 |
| `sslbl_ja3` | abuse.ch SSLBL JA3 Fingerprints | CSV | JA3 | Hourly | 35 |
| `threatcluster_combined` | ThreatCluster Combined | CSV | IP, Domain, Hash | Daily | 25 |
| `threatcluster_domains` | ThreatCluster Domains | TXT | Domain | Daily | 25 |
| `threatcluster_ips` | ThreatCluster IPs | TXT | IP | Daily | 25 |
| `threatcluster_hashes` | ThreatCluster Hashes | TXT | Hash | Daily | 25 |
| `threatclaw_misp` | ThreatClaw Community MISP Feed | JSON | MISP Events (IP, Domain, URL, Hash) | Daily | 25 |

### C2 & Botnet Infrastructure
| key | feed | format | IOC types | frequency | weight |
| --- | --- | --- | --- | --- | --- |
| `feodo` | Feodo Tracker C2 IPs | TXT | IP | Hourly | 45 |
| `c2intel_domains` | C2IntelFeeds Domains | CSV | Domain | Daily | 40 |
| `c2intel_30d` | C2IntelFeeds 30d Filtered | CSV | Domain, URL, IP | Daily | 45 |
| `threatview_cobaltstrike` | ThreatView Cobalt Strike C2 | TXT | IP, Domain | Daily | 45 |
| `threatview_ips` | ThreatView High-Confidence IPs | TXT | IP | Daily | 35 |
| `threatview_domains` | ThreatView High-Confidence Domains | TXT | Domain | Daily | 35 |

### Phishing & Malicious URLs
| key | feed | format | IOC types | frequency | weight |
| --- | --- | --- | --- | --- | --- |
| `openphish` | OpenPhish Community Feed | TXT | URL | 12 hours | 40 |
| `urlabuse_malware` | URL Abuse Malware URLs | TXT | URL | Daily | 40 |
| `urlabuse_phishing` | URL Abuse Phishing URLs | TXT | URL | Daily | 40 |
| `urlabuse_full` | URL Abuse Full Feed | JSON | URL, Domain, Metadata | Daily | 40 |

### Scanner & Edge Blocklists
| key | feed | format | IOC types | frequency | weight |
| --- | --- | --- | --- | --- | --- |
| `et_compromised` | Emerging Threats Compromised IPs | TXT | IP | Daily | 35 |
| `spamhaus_drop` / `spamhaus_dropv6` | Spamhaus DROP / DROPv6 | TXT | CIDR | Daily | 30 |
| `cins` | CINS Score Badguys | TXT | IP | Daily | 25 |
| `carpathian_ips` | Carpathian Malicious IPs | TXT | IP | Hourly | 25 |
| `carpathian_paths` | Carpathian Probed Exploit Paths | JSON | URI Paths | Hourly | 20 |
| `blocklist_de` | blocklist.de All | TXT | IP | Hourly | 20 |
| `firehol_level1` | FireHOL Level 1 | TXT | CIDR | Daily | 15 |
| `tor_exit` | Tor Exit Nodes | TXT | IP | Hourly | 12 |
| `cisa_kev` | CISA Known Exploited Vulnerabilities (KEV) | JSON | CVE | Daily | — |

### Master Feed Directories & Knowledge Base
| key | feed | format | IOC types | frequency | weight |
| --- | --- | --- | --- | --- | --- |
| `bertjanp_feeds` | Bert-JanP Open-Source Threat Intel Feeds | CSV | Feed Catalog | Daily | — |
| `kraloveckey_feeds` | kraloveckey Threat Intelligence Feeds | CSV | Feed Catalog | Daily | — |
| `mitre_attack` | MITRE ATT&CK Enterprise | STIX | Knowledge Base | Quarterly | — |

`sync --all` fetches all indicator/IOC/catalog feeds; `sync --group <name>` syncs a specific category (e.g. `phishing`, `c2`, `scanner`); the ~50 MB ATT&CK bundle is pulled explicitly with `sync --source mitre_attack` (or `--with-kb`).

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
├── commands/             sync · triage · hunt · sweep · email · log · case · serve · …
├── sources/              one class per keyless feed + STIX parser + registry
├── store/                SQLite schema, repositories, workspace
├── services/             HttpClient (offline guard) · DNS/RDAP/ASN · GeoIp
├── ui/                   Theme + Renderer (red-team console chrome, non-TTY fallback)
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

## Building and Testing

```bash
git clone https://github.com/johnmelodyme/spectre.git
cd spectre
bundle install
rake test        # 104 runs, 783 assertions — no network required
bin/console      # IRB with spectre loaded
gem build spectre.gemspec
```

The suite includes an offline-contract test that stubs `Net::HTTP.start` to raise, proving an offline triage never opens a socket, and sync tests that drive the full ingest path through an injected transport.

## Documentation

### Getting Started

- [Quick Start](#quick-start): sync, geolocation, first triage, and pipeline usage
- [Usage](#usage): the full `spectre --help` output — commands, global options, quick start
- [Red Team Console](#red-team-console-ui--tui): the red/black ops theme, the interactive TUI, and colour controls
- [Commands](#commands): every subcommand, global options, and exit codes
- [Data Sources](#data-sources-all-keyless): the 36 keyless sources and the ATT&CK bundle

### Background

- [Intended Use & Scope](#intended-use--scope): what spectre is for, and what it deliberately is not
- [Scoring Model](#scoring-model): feed weights, the 100-point cap, and verdict thresholds
- [Offline-First Architecture](#offline-first-architecture): directory layout, the no-socket contract, and the cache layout

### Project

- [Technical documentation (`doc/`)](doc/index.html): architecture, triage engine, data &amp; feeds, and full CLI reference as static HTML/CSS
- [CHANGELOG](CHANGELOG.md) · [Code of Conduct](CODE_OF_CONDUCT.md) · [License](LICENSE.txt)

## License

MIT — see `LICENSE.txt`. Geolocation databases keep their own upstream
licences (MaxMind GeoLite2 / db-ip); Spectre does not redistribute them.

## About

Offline-first incident response OSINT triage, in Ruby — no API keys, no sockets unless you ask. | 应急响应 OSINT 初筛工具，离线优先，除非主动要求否则不发一个包。
