## [Unreleased]

## [0.1.0] - 2026-12-07

Initial release — offline-first incident response OSINT triage CLI.

### Added

- `spectre sync` — keyless threat-feed ingestion into SQLite:
  Feodo Tracker C2, Emerging Threats compromised hosts, CINS Score,
  blocklist.de, Tor exit nodes, Spamhaus DROP / DROPv6, IPsum, FireHOL level 1,
  plus the MITRE ATT&CK Enterprise STIX bundle (`--source mitre_attack`).
  Conditional requests (ETag / If-Modified-Since), `--force`, per-source
  error isolation and sync bookkeeping.
- `spectre triage <ip>` — offline correlation against the local cache with a
  weighted scoring model and ordered verdicts
  (`clean` / `unknown` / `low` / `suspicious` / `malicious`).
  Opt-in `--live` enrichment (RDAP, reverse PTR, Team Cymru origin ASN) with
  local caching of every answer; `--refresh` forces a re-query.
  `--format json`, `--file`, `--fail-on`, `--no-color`.
- `spectre geo status|import|download` — local MaxMind `.mmdb` management,
  gzip-aware downloads, post-import verification.
- `spectre attack stats|search|show|group` — MITRE ATT&CK knowledge base
  queries (techniques, groups, technique↔group mappings, CVE references).
- `spectre sources` and `spectre db stats|feeds|path|reset`.
- Offline guarantees: `HttpClient(offline: true)` raises `OfflineError`, and a
  test proves an offline triage never calls `Net::HTTP`.
- 48 minitest examples covering indicators, parsers, scoring, the store, the
  CLI and the offline contract.
