# frozen_string_literal: true

module Spectre
  module Store
    # Creates the IR OSINT schema.
    #
    # Design notes:
    # * `indicators.range_start_int/range_end_int` (IPv4) and
    #   `range_start_hex/range_end_hex` (IPv6, fixed width so plain string
    #   comparison is numerically correct) turn "is this IP inside any cached
    #   CIDR?" into one indexed range scan.
    # * `feeds` keeps sync bookkeeping (etag, last status, counts) so `sync`
    #   can be re-run safely and reported on.
    # * `enrichment_cache` stores live RDAP/PTR/ASN answers so a second triage
    #   of the same IP is fully offline.
    class Schema
      def initialize(db)
        @db = db
      end

      def apply_v1
        @db.transaction do
          feeds
          indicators
          indicator_hits
          enrichment_cache
          asn_cache
          attack_knowledge_base
        end
      end

      def apply_v2
        @db.transaction do
          iocs
          ioc_hits
        end
      end

      def apply_v3
        @db.transaction do
          allowlist
          custom_feeds
          cases
          case_items
          case_notes
          watchlist
          triage_history
          live_enrichment_kv
        end
      end

      private

      def feeds
        @db.run(<<~SQL)
          CREATE TABLE feeds (
            id              INTEGER PRIMARY KEY,
            source_key      TEXT    NOT NULL UNIQUE,
            name            TEXT    NOT NULL,
            url             TEXT    NOT NULL,
            kind            TEXT    NOT NULL,
            category        TEXT    NOT NULL DEFAULT 'hostile',
            weight          INTEGER NOT NULL DEFAULT 10,
            last_sync_at    TEXT,
            last_status     TEXT,
            last_error      TEXT,
            last_count      INTEGER NOT NULL DEFAULT 0,
            total_syncs     INTEGER NOT NULL DEFAULT 0,
            etag            TEXT,
            last_modified   TEXT
          )
        SQL
      end

      def indicators
        @db.run(<<~SQL)
          CREATE TABLE indicators (
            id              INTEGER PRIMARY KEY,
            value           TEXT    NOT NULL UNIQUE,
            family          INTEGER NOT NULL,
            is_cidr         INTEGER NOT NULL DEFAULT 0,
            prefix          INTEGER NOT NULL,
            range_start_int INTEGER,
            range_end_int   INTEGER,
            range_start_hex TEXT,
            range_end_hex   TEXT,
            first_seen      TEXT    NOT NULL DEFAULT (datetime('now')),
            last_seen       TEXT    NOT NULL DEFAULT (datetime('now'))
          )
        SQL
        @db.run("CREATE INDEX idx_indicators_v4 ON indicators (family, range_start_int, range_end_int)")
        @db.run("CREATE INDEX idx_indicators_v6 ON indicators (family, range_start_hex, range_end_hex)")
      end

      def indicator_hits
        @db.run(<<~SQL)
          CREATE TABLE indicator_hits (
            indicator_id INTEGER NOT NULL REFERENCES indicators(id) ON DELETE CASCADE,
            feed_id      INTEGER NOT NULL REFERENCES feeds(id)      ON DELETE CASCADE,
            raw_score    INTEGER,
            note         TEXT,
            first_seen   TEXT NOT NULL DEFAULT (datetime('now')),
            last_seen    TEXT NOT NULL DEFAULT (datetime('now')),
            PRIMARY KEY (indicator_id, feed_id)
          )
        SQL
        @db.run("CREATE INDEX idx_hits_feed ON indicator_hits (feed_id)")
      end

      def enrichment_cache
        @db.run(<<~SQL)
          CREATE TABLE enrichment_cache (
            ip            TEXT PRIMARY KEY,
            ptr           TEXT,
            rdap_json     TEXT,
            rdap_handle   TEXT,
            rdap_country  TEXT,
            rdap_created  TEXT,
            rdap_updated  TEXT,
            network       TEXT,
            asn           INTEGER,
            asn_org       TEXT,
            fetched_at    TEXT NOT NULL DEFAULT (datetime('now')),
            expires_at    TEXT
          )
        SQL
      end

      def asn_cache
        @db.run(<<~SQL)
          CREATE TABLE asn_cache (
            origin     TEXT PRIMARY KEY,
            asn        INTEGER NOT NULL,
            as_name    TEXT,
            cc         TEXT,
            fetched_at TEXT NOT NULL DEFAULT (datetime('now'))
          )
        SQL
      end

      def attack_knowledge_base
        @db.run(<<~SQL)
          CREATE TABLE attack_techniques (
            id             TEXT PRIMARY KEY,
            name           TEXT NOT NULL,
            tactic         TEXT,
            platform       TEXT,
            is_subtechnique INTEGER NOT NULL DEFAULT 0,
            description    TEXT,
            url            TEXT,
            revoked        INTEGER NOT NULL DEFAULT 0
          )
        SQL
        @db.run("CREATE INDEX idx_attack_tactic ON attack_techniques (tactic)")

        @db.run(<<~SQL)
          CREATE TABLE attack_groups (
            id          TEXT PRIMARY KEY,
            name        TEXT NOT NULL,
            aliases     TEXT,
            description TEXT,
            url         TEXT
          )
        SQL

        @db.run(<<~SQL)
          CREATE TABLE attack_technique_groups (
            technique_id TEXT NOT NULL,
            group_id     TEXT NOT NULL,
            PRIMARY KEY (technique_id, group_id)
          )
        SQL

        @db.run(<<~SQL)
          CREATE TABLE attack_external_refs (
            object_id   TEXT NOT NULL,
            source      TEXT NOT NULL,
            external_id TEXT NOT NULL DEFAULT '',
            url         TEXT,
            PRIMARY KEY (object_id, source, external_id)
          )
        SQL
      end

      def iocs
        @db.run(<<~SQL)
          CREATE TABLE IF NOT EXISTS iocs (
            id         INTEGER PRIMARY KEY,
            ioc_type   TEXT    NOT NULL,
            value      TEXT    NOT NULL,
            first_seen TEXT    NOT NULL DEFAULT (datetime('now')),
            last_seen  TEXT    NOT NULL DEFAULT (datetime('now')),
            UNIQUE (ioc_type, value)
          )
        SQL
        @db.run("CREATE INDEX IF NOT EXISTS idx_iocs_value ON iocs (value)")
        @db.run("CREATE INDEX IF NOT EXISTS idx_iocs_type_value ON iocs (ioc_type, value)")
      end

      def ioc_hits
        @db.run(<<~SQL)
          CREATE TABLE IF NOT EXISTS ioc_hits (
            ioc_id     INTEGER NOT NULL REFERENCES iocs(id)  ON DELETE CASCADE,
            feed_id    INTEGER NOT NULL REFERENCES feeds(id) ON DELETE CASCADE,
            raw_score  INTEGER,
            note       TEXT,
            first_seen TEXT    NOT NULL DEFAULT (datetime('now')),
            last_seen  TEXT    NOT NULL DEFAULT (datetime('now')),
            PRIMARY KEY (ioc_id, feed_id)
          )
        SQL
        @db.run("CREATE INDEX IF NOT EXISTS idx_ioc_hits_feed ON ioc_hits (feed_id)")
      end

      def allowlist
        @db.run(<<~SQL)
          CREATE TABLE IF NOT EXISTS allowlist (
            id         INTEGER PRIMARY KEY,
            ioc_type   TEXT    NOT NULL,
            value      TEXT    NOT NULL,
            reason     TEXT,
            added_by   TEXT,
            created_at TEXT    NOT NULL DEFAULT (datetime('now')),
            UNIQUE (ioc_type, value)
          )
        SQL
        @db.run("CREATE INDEX IF NOT EXISTS idx_allowlist_type_value ON allowlist (ioc_type, value)")
      end

      def custom_feeds
        @db.run(<<~SQL)
          CREATE TABLE IF NOT EXISTS custom_feeds (
            id         INTEGER PRIMARY KEY,
            source_key TEXT    NOT NULL UNIQUE,
            name       TEXT    NOT NULL,
            location   TEXT    NOT NULL,
            format     TEXT    NOT NULL DEFAULT 'txt',
            ioc_type   TEXT    NOT NULL DEFAULT 'auto',
            category   TEXT    NOT NULL DEFAULT 'hostile',
            weight     INTEGER NOT NULL DEFAULT 30,
            enabled    INTEGER NOT NULL DEFAULT 1,
            created_at TEXT    NOT NULL DEFAULT (datetime('now'))
          )
        SQL
      end

      def cases
        @db.run(<<~SQL)
          CREATE TABLE IF NOT EXISTS cases (
            id          INTEGER PRIMARY KEY,
            case_key    TEXT    NOT NULL UNIQUE,
            title       TEXT    NOT NULL,
            status      TEXT    NOT NULL DEFAULT 'open',
            severity    TEXT    NOT NULL DEFAULT 'medium',
            description TEXT,
            tags        TEXT,
            created_at  TEXT    NOT NULL DEFAULT (datetime('now')),
            updated_at  TEXT    NOT NULL DEFAULT (datetime('now'))
          )
        SQL
      end

      def case_items
        @db.run(<<~SQL)
          CREATE TABLE IF NOT EXISTS case_items (
            id          INTEGER PRIMARY KEY,
            case_id     INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
            ioc_type    TEXT    NOT NULL,
            value       TEXT    NOT NULL,
            verdict     TEXT,
            score       INTEGER NOT NULL DEFAULT 0,
            result_json TEXT,
            note        TEXT,
            added_at    TEXT    NOT NULL DEFAULT (datetime('now')),
            UNIQUE (case_id, ioc_type, value)
          )
        SQL
        @db.run("CREATE INDEX IF NOT EXISTS idx_case_items_case ON case_items (case_id)")
      end

      def case_notes
        @db.run(<<~SQL)
          CREATE TABLE IF NOT EXISTS case_notes (
            id         INTEGER PRIMARY KEY,
            case_id    INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
            body       TEXT    NOT NULL,
            author     TEXT,
            created_at TEXT    NOT NULL DEFAULT (datetime('now'))
          )
        SQL
        @db.run("CREATE INDEX IF NOT EXISTS idx_case_notes_case ON case_notes (case_id)")
      end

      def watchlist
        @db.run(<<~SQL)
          CREATE TABLE IF NOT EXISTS watchlist (
            id              INTEGER PRIMARY KEY,
            ioc_type        TEXT    NOT NULL,
            value           TEXT    NOT NULL,
            label           TEXT,
            last_verdict    TEXT    NOT NULL DEFAULT 'unknown',
            last_score      INTEGER NOT NULL DEFAULT 0,
            last_hits       INTEGER NOT NULL DEFAULT 0,
            last_checked_at TEXT,
            created_at      TEXT    NOT NULL DEFAULT (datetime('now')),
            UNIQUE (ioc_type, value)
          )
        SQL
      end

      def triage_history
        @db.run(<<~SQL)
          CREATE TABLE IF NOT EXISTS triage_history (
            id         INTEGER PRIMARY KEY,
            ioc_type   TEXT    NOT NULL,
            value      TEXT    NOT NULL,
            verdict    TEXT    NOT NULL,
            score      INTEGER NOT NULL DEFAULT 0,
            hits_count INTEGER NOT NULL DEFAULT 0,
            feeds      TEXT,
            mode       TEXT    NOT NULL DEFAULT 'offline',
            triaged_at TEXT    NOT NULL DEFAULT (datetime('now'))
          )
        SQL
        @db.run("CREATE INDEX IF NOT EXISTS idx_triage_history_val ON triage_history (value, triaged_at)")
      end

      def live_enrichment_kv
        @db.run(<<~SQL)
          CREATE TABLE IF NOT EXISTS live_enrichment_kv (
            target       TEXT NOT NULL,
            kind         TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            fetched_at   TEXT NOT NULL DEFAULT (datetime('now')),
            PRIMARY KEY (target, kind)
          )
        SQL
      end
    end
  end
end
