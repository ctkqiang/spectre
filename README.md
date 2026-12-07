# spectre

Offline-first incident response OSINT triage — correlate an IP against locally cached threat feeds without disclosing the IP you are investigating.

[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE.txt) [![Ruby](https://img.shields.io/badge/ruby-3.2%2B-e0115f)](#requirements) [![Tests](https://img.shields.io/badge/tests-53%20passing-brightgreen)](#building-and-testing) [![Offline](https://img.shields.io/badge/triage-offline%20by%20default-2ea44f)](#offline-first-architecture)

## Overview

> **Offline by default — no API keys, no telemetry.** spectre is not a replacement for a SIEM, MISP, or a full threat-intel platform. It is a single-binary triage companion for the first five minutes of an incident: you have an IP, you want a defensible verdict *now*, and you do not want to hand the IP you are investigating to a third-party API while doing it.

spectre syncs public, keyless threat feeds (botnet C2 lists, compromised-host feeds, hijacked netblocks, Tor exits, aggregated blacklists) into a local SQLite cache, optionally pairs them with local MaxMind geolocation/ASN `.mmdb` files, and scores an IP against that cache in **sub-millisecond** time. Every query path after the initial `sync` is disk-only; network enrichment (RDAP, reverse PTR, Team Cymru ASN) exists but is opt-in behind `--live`, and its answers are cached so each IP is disclosed at most once.

```
sync (network, once)                          triage (disk only)
+-------------------------------+             +--------------------------------+
| 9 keyless feeds + ATT&CK STIX |             | spectre triage <ip>            |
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
- **Gems**: `sqlite3` (~> 1.7, tested with 2.10) and `maxminddb` (~> 0.1) — everything else is standard library (`ipaddr`, `resolv`, `net/http`, `optparse`, `zlib`, `csv`).
- **Disk & network**: ~50 MiB for the SQLite cache after `sync --all`, ~58 MiB for the optional `.mmdb` pair, and one-time network access for `spectre sync` / `spectre geo download`.

## Install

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

## Quick Start

Pull the feeds once (network), then everything else is local:

```bash
spectre sync --all
```

Optional but recommended — local geolocation and ASN (disk-only afterwards):

```bash
spectre geo download --type city
spectre geo download --type asn
```

Triage an IP — offline, no packets leave your machine:

```bash
spectre triage 35.210.235.16
```

```
╭─ SPECTRE · IR-OSINT TRIAGE ──────────────────────╮
│  target  35.210.235.16                           │
│  time    2026-12-07 16:43:51 UTC                 │
│  mode    offline · no network queries were made  │
╰──────────────────────────────────────────────────╯

   MALICIOUS   ████████████████████  100/100

  Reasons
  ────────────────────────────────────────────────
    ▸ 4 feed hit(s) across 4 source(s) -> 100/100
    ▸ dominant source: et_compromised (+35)
    ▸ categories: hostile, scanner, aggregated

  Cached feed hits (4)
  ────────────────────────────────────────────────
    FEED            CATEGORY    WEIGHT  RAW  NOTE
    ──────────────  ──────────  ──────  ───  ──────────────
    et_compromised  hostile         35    -  et compromised
    cins            scanner         25    -  cins badguy
    blocklist_de    scanner         20    -  blocklist.de
    ipsum           aggregated      21    6  6 blacklists

  ✔ completed in 0.61 ms
```

Colour and box-drawing glyphs appear only on a real terminal — pipes, `NO_COLOR` and `--no-color` get the same layout as clean text.

Registry/DNS enrichment only when you explicitly ask for it:

```bash
spectre triage 8.8.8.8 --live          # RDAP + PTR + Team Cymru, cached after first run
spectre triage 8.8.8.8 --refresh       # force a real re-query
```

Pipeline-friendly output:

```bash
spectre triage --file ips.txt --format json --fail-on suspicious > report.json
```

## Key Features

- **Sub-millisecond offline triage**: an indexed SQLite range scan (`idx_indicators_v4`) matches plain IPs and CIDRs — IPv4 and IPv6 — in ~0.6 ms over a 152k-indicator cache; a warm `engine.call` measures 0.5–1 ms.

- **Opt-in live enrichment with a local cache**: RDAP, reverse PTR, and Team Cymru origin-ASN lookups run only with `--live`, are written to the enrichment table, and satisfy subsequent `--live` runs without a socket — the investigated IP is disclosed at most once per IP.

- **Block-page-safe sync**: conditional requests (ETag / If-Modified-Since) skip unchanged feeds, and a 200 response that parses to zero indicators fails *before* touching the cache, so an upstream block page or format change can never wipe a good local copy.

- **Ordered verdicts with explainable scoring**: weighted feed contributions (capped at 100) map to `clean` / `unknown` / `low` / `suspicious` / `malicious`, and every verdict lists the feeds, weights, and reasoning behind it.

- **MITRE ATT&CK knowledge base**: the Enterprise STIX bundle is ingested into SQLite (`spectre sync --source mitre_attack`) and queryable offline — `attack search`, `attack show T1486`, `attack group G0016`, with CVE references and technique↔group mappings.

- **Machine-readable output**: `--format json` emits a versioned `spectre.triage.v1` document (single target) or an array (multi-target), and `--fail-on <low|suspicious|malicious>` turns a verdict into a non-zero exit code for CI.

## Data Sources (all keyless)

| key | feed | kind | score weight |
| --- | --- | --- | --- |
| `feodo` | Feodo Tracker botnet C2 IPs (abuse.ch) | ip | 45 |
| `et_compromised` | Emerging Threats compromised hosts | ip | 35 |
| `spamhaus_drop` / `spamhaus_dropv6` | Spamhaus DROP hijacked netblocks | cidr | 30 |
| `cins` | CINS Score badguys | ip | 25 |
| `blocklist_de` | blocklist.de reported attackers | ip | 20 |
| `ipsum` | IPsum aggregated blacklists (count → bounded bonus) | ip | 20 |
| `firehol_level1` | FireHOL level 1 netset | cidr | 15 |
| `tor_exit` | Tor exit nodes (anonymizer, not malicious) | ip | 12 |
| `mitre_attack` | MITRE ATT&CK Enterprise (STIX bundle) | stix | knowledge base |

`sync --all` fetches the nine indicator feeds; the ~50 MB ATT&CK bundle is pulled explicitly with `sync --source mitre_attack` (or `--with-kb`).

## Scoring Model

Every feed hit contributes its weight (IPsum adds a bounded bonus derived from its blacklist count). Contributions are summed and capped at 100:

| score | verdict |
| --- | --- |
| ≥ 65 | `malicious` |
| 35–64 | `suspicious` |
| 12–34 | `low` |
| 1–11 | `clean` |
| 0 (no hits) | `unknown` |

Private/reserved addresses are never scored against external feeds and always report `unknown`.

## Commands

| Command | Purpose |
| --- | --- |
| `spectre sync [--all\|--source a,b] [--with-kb] [--force]` | Fetch and normalize keyless feeds into SQLite |
| `spectre triage <ip> [...] [--live] [--refresh] [--format json] [--fail-on malicious]` | Correlate an IP against the local cache |
| `spectre sources` | List sources, weights and last sync time |
| `spectre db stats\|feeds\|path\|reset --yes` | Inspect / maintain the local cache |
| `spectre geo status\|import\|download` | Manage local MaxMind `.mmdb` files |
| `spectre attack stats\|search\|show\|group` | Query the cached MITRE ATT&CK knowledge base |

Global options: `--data-dir DIR` (default `./data`, env `SPECTRE_DATA_DIR`), `--timeout N`, `-v`, `-h`.

Exit codes: `0` success, `1` runtime error (or `--fail-on` threshold reached), `2` usage error.

## Offline-First Architecture

```
lib/spectre
├── application.rb        CLI entry point (OptionParser + dispatch)
├── config.rb             paths, timeouts, mirrors
├── commands/             sync · triage · db · geo · attack · sources
├── sources/              one class per keyless feed + STIX parser + registry
├── store/                SQLite schema, repositories, prepared-statement cache
├── services/             HttpClient (offline guard) · DNS/RDAP/ASN · GeoIp · ATT&CK facade
├── triage/               Engine (pipeline) + Scorer (verdicts)
├── report/               TextReport (ANSI) · JsonReport (machine readable)
└── models/               Indicator · Finding · GeoRecord · TriageResult · Verdict
```

Contract enforced by the code:

1. `Spectre::Services::HttpClient.new(offline: true)` raises `Spectre::OfflineError` on any request — a guard for embedding.
2. The triage engine only constructs an `HttpClient` inside `enrich_live`, which is reached exclusively when `--live` was passed (`test/offline_guard_test.rb` stubs `Net::HTTP.start` and asserts it is never called).
3. Feed bodies, `.mmdb` files and previous live answers all live under `./data`, so a second run of the same triage is fully local.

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
rake test        # 53 examples, 230 assertions — no network required
bin/console      # IRB with spectre loaded
gem build spectre.gemspec
```

The suite includes an offline-contract test that stubs `Net::HTTP.start` to raise, proving an offline triage never opens a socket, and sync tests that drive the full ingest path through an injected transport.

## Documentation

### Getting Started

- [Quick Start](#quick-start): sync, geolocation, first triage, and pipeline usage
- [Commands](#commands): every subcommand, global options, and exit codes
- [Data Sources](#data-sources-all-keyless): the nine keyless feeds and the ATT&CK bundle

### Background

- [Intended Use & Scope](#intended-use--scope): what spectre is for, and what it deliberately is not
- [Scoring Model](#scoring-model): feed weights, the 100-point cap, and verdict thresholds
- [Offline-First Architecture](#offline-first-architecture): directory layout, the no-socket contract, and the cache layout

### Project

- [CHANGELOG](CHANGELOG.md) · [Code of Conduct](CODE_OF_CONDUCT.md) · [License](LICENSE.txt)

## License

MIT. See [LICENSE](LICENSE.txt). Geolocation databases keep their own upstream licences (MaxMind GeoLite2 / db-ip); spectre does not redistribute them.

## About

Offline-first incident response OSINT triage, in Ruby — no API keys, no sockets unless you ask. | 应急响应 OSINT 初筛工具，离线优先，除非主动要求否则不发一个包。

[johnmelodyme.github.io/spectre/](https://github.com/johnmelodyme/spectre)
