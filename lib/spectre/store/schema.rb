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
    end
  end
end
