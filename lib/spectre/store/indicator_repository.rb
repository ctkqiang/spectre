# frozen_string_literal: true

module Spectre
  module Store
    # Stores normalized indicators and answers containment queries.
    #
    # This is the hot path of an offline triage: one indexed range scan that
    # returns every feed that has ever flagged the queried IP.
    class IndicatorRepository
      def initialize(db)
        @db = db
      end

      # Replace everything a feed contributed on this sync. Keeps the cache an
      # exact mirror of the upstream list (removing IPs that dropped out).
      def replace_for_feed(feed_id, entries)
        @db.transaction do
          @db.run("DELETE FROM indicator_hits WHERE feed_id = ?", [feed_id])
          entries.each do |entry|
            insert_entry(entry, feed_id, Models::Indicator.parse(entry.value))
          end
        end
        entries.size
      end

      # All cached indicators covering +ip+ (an IP string).
      def find_covering(ip)
        target = Models::Indicator.parse(ip)
        return find_covering_v6(target) if target.ipv6?

        @db.select_hashes(<<~SQL, [target.range_start_int, target.range_start_int])
          #{COVERING_SELECT}
          WHERE i.family = 4
            AND i.range_start_int <= ? AND i.range_end_int >= ?
          ORDER BY f.weight DESC, f.source_key
        SQL
      end

      # All cached indicators overlapping or inside +cidr+ (IPv4 or IPv6 CIDR/IP).
      def find_in_cidr(cidr, limit: 500)
        target = Models::Indicator.parse(cidr)
        if target.ipv6?
          @db.select_hashes(<<~SQL, [target.range_end_hex, target.range_start_hex, limit])
            #{COVERING_SELECT}
            WHERE i.family = 6
              AND i.range_start_hex <= ? AND i.range_end_hex >= ?
            ORDER BY f.weight DESC, i.value, f.source_key
            LIMIT ?
          SQL
        else
          @db.select_hashes(<<~SQL, [target.range_end_int, target.range_start_int, limit])
            #{COVERING_SELECT}
            WHERE i.family = 4
              AND i.range_start_int <= ? AND i.range_end_int >= ?
            ORDER BY f.weight DESC, i.value, f.source_key
            LIMIT ?
          SQL
        end
      end

      # Cached prefixes associated with +asn+ from asn_cache / enrichment_cache.
      def prefixes_for_asn(asn)
        num = asn.to_s.sub(/\AAS/i, "").to_i
        return [] if num <= 0

        from_asn = @db.select_hashes("SELECT origin FROM asn_cache WHERE asn = ?", [num]).map { |r| r["origin"] }
        from_enr = @db.select_hashes("SELECT DISTINCT ip FROM enrichment_cache WHERE asn = ?", [num]).map { |r| r["ip"] }
        (from_asn + from_enr).compact.uniq
      end

      def count
        @db.count("indicators")
      end

      def hits_count
        @db.count("indicator_hits")
      end

      private

      COVERING_SELECT = <<~SQL
        SELECT i.value                 AS indicator,
               i.is_cidr               AS is_cidr,
               i.first_seen            AS indicator_first_seen,
               f.source_key            AS feed_key,
               f.name                  AS feed_name,
               f.url                   AS feed_url,
               f.category              AS category,
               f.weight                AS weight,
               f.last_sync_at          AS feed_synced_at,
               h.raw_score             AS raw_score,
               h.note                  AS note,
               h.first_seen            AS first_seen,
               h.last_seen             AS last_seen
        FROM indicators i
        JOIN indicator_hits h ON h.indicator_id = i.id
        JOIN feeds f         ON f.id = h.feed_id
      SQL

      def find_covering_v6(target)
        @db.select_hashes(<<~SQL, [target.range_start_hex, target.range_start_hex])
          #{COVERING_SELECT}
          WHERE i.family = 6
            AND i.range_start_hex <= ? AND i.range_end_hex >= ?
          ORDER BY f.weight DESC, f.source_key
        SQL
      end

      def insert_entry(entry, feed_id, ind)
        binds = [ind.to_s, ind.family, ind.cidr? ? 1 : 0, ind.prefix,
                 ind.range_start_int, ind.range_end_int,
                 ind.range_start_hex, ind.range_end_hex]
        @db.run(<<~SQL, binds)
          INSERT INTO indicators
            (value, family, is_cidr, prefix, range_start_int, range_end_int,
             range_start_hex, range_end_hex)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(value) DO UPDATE SET last_seen = datetime('now')
        SQL

        indicator_id = @db.scalar(
          "SELECT id FROM indicators WHERE value = ?", [ind.to_s]
        )

        @db.run(<<~SQL, [indicator_id, feed_id, entry.score, entry.note])
          INSERT INTO indicator_hits (indicator_id, feed_id, raw_score, note)
          VALUES (?, ?, ?, ?)
          ON CONFLICT(indicator_id, feed_id) DO UPDATE SET
            raw_score = excluded.raw_score,
            note      = excluded.note,
            last_seen = datetime('now')
        SQL
      end
    end
  end
end
