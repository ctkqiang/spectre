# frozen_string_literal: true

require "json"

module Spectre
  module Store
    # Persists live enrichment answers (RDAP, PTR, Team Cymru ASN) so that the
    # first `--live` triage is the last one that needs the network for that IP.
    class EnrichmentRepository
      def initialize(db)
        @db = db
      end

      def get(ip, max_age_days: 30)
        row = @db.first_row(<<~SQL, [ip, days_ago(max_age_days)])
          SELECT * FROM enrichment_cache WHERE ip = ? AND fetched_at >= ?
        SQL
        return nil unless row

        row = row.transform_keys(&:to_s)
        raw_rdap = row.delete("rdap_json")
        row["rdap"] = raw_rdap ? JSON.parse(raw_rdap) : nil
        row
      end

      def put(ip, attrs)
        binds = [
          ip,
          attrs[:ptr],
          attrs[:rdap_json] ? attrs[:rdap_json].to_json : nil,
          attrs[:rdap_handle],
          attrs[:rdap_country],
          attrs[:rdap_created],
          attrs[:rdap_updated],
          attrs[:network],
          attrs[:asn],
          attrs[:asn_org]
        ]
        @db.run(<<~SQL, binds)
          INSERT INTO enrichment_cache
            (ip, ptr, rdap_json, rdap_handle, rdap_country, rdap_created,
             rdap_updated, network, asn, asn_org, fetched_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))
          ON CONFLICT(ip) DO UPDATE SET
            ptr          = excluded.ptr,
            rdap_json    = excluded.rdap_json,
            rdap_handle  = excluded.rdap_handle,
            rdap_country = excluded.rdap_country,
            rdap_created = excluded.rdap_created,
            rdap_updated = excluded.rdap_updated,
            network      = excluded.network,
            asn          = excluded.asn,
            asn_org      = excluded.asn_org,
            fetched_at   = datetime('now')
        SQL
      end

      def put_asn(prefix, asn, as_name, cc)
        @db.run(<<~SQL, [prefix, asn, as_name, cc])
          INSERT INTO asn_cache (origin, asn, as_name, cc)
          VALUES (?, ?, ?, ?)
          ON CONFLICT(origin) DO UPDATE SET
            asn = excluded.asn, as_name = excluded.as_name, cc = excluded.cc
        SQL
      end

      def asn_for(ip)
        @db.first_row(
          "SELECT asn, as_name, cc FROM asn_cache WHERE origin = ?", [ip]
        )
      end

      def count
        @db.count("enrichment_cache")
      end

      private

      def days_ago(days)
        (Time.now.utc - (days * 86_400)).strftime("%Y-%m-%d %H:%M:%S")
      end
    end
  end
end
