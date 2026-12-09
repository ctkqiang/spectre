## [Unreleased]

### Added

- **Red-team console theme** across every human-facing surface: a block-letter
  `SPECTRE` ASCII banner (real terminals, ≥ 60 columns only), a white-on-red
  `RED TEAM OPS` pill, a `[0 API KEYS] [NO TELEMETRY] [NO SOCKETS UNLESS
  --live]` capability strip, and new `☠ ⚑ ❯ ▮` ops glyphs with plain-ASCII
  fallbacks. Verdict and status colours stay semantic.
- Interactive TUI (`spectre interactive` / `tui` / `menu` / `-i`) restyled as
  an ops console: `RED TEAM // INTERACTIVE MODE` status panel, red `⚑ [n]` menu
  keys, a red-team boot banner, and a `❯` prompt with a ready line.
- README "Red Team console (UI & TUI)" section documenting the theme, a full
  TUI transcript, and the colour/banner controls table.

### Changed

- Console chrome moved from cyan to red: `brand` / `accent` styles are now
  bold bright-red, panel and section titles, rules, `--help` command names,
  and the `OFFLINE` badge are red, and `LIVE` renders white-on-red.
- Modern static-TUI output (`Spectre::UI`): rounded header panels,
  rule-titled sections, verdict pills, score bars, Unicode-aligned tables
  and status glyphs (`✓ ✗ ○ ⚠ ● ▸ →`) across `triage`, `sync`, `sources`,
  `db`, `geo` and `attack`. Pure ANSI — no alternate screen, no cursor
  movement — so output stays pipeable, redirectable and testable. Colour
  auto-disables for pipes, `NO_COLOR`, `TERM=dumb` and `--no-color`.

### Changed

- Merged the stray `lib/spectre/service/` directory into `lib/spectre/services/`:
  `MITREEnterpriseAttack` now lives with the other service objects as
  `Spectre::Services::MITREEnterpriseAttack` (alias `Spectre::Services::MITRE`),
  and the legacy require shim is gone.
- README rewritten in the capybara house style (badge strip, blockquoted
  overview with ASCII diagram, intended-use boundary, categorized docs
  index, bilingual about) with the triage example refreshed to the new
  output.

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
