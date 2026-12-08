# frozen_string_literal: true

module Spectre
  module Store
    # Persistent watchlist of indicators for retro-hunting across feed updates.
    class WatchlistRepository
      def initialize(db)
        @db = db
      end

      def add(value:, ioc_type:, label: nil, verdict: "unknown", score: 0, hits: 0)
        @db.run(<<~SQL, [ioc_type.to_s, value.to_s.strip, label, verdict.to_s, score.to_i, hits.to_i])
          INSERT INTO watchlist (ioc_type, value, label, last_verdict, last_score, last_hits, last_checked_at)
          VALUES (?, ?, ?, ?, ?, ?, datetime('now'))
          ON CONFLICT(ioc_type, value) DO UPDATE SET
            label = COALESCE(excluded.label, watchlist.label)
        SQL
        find(value, ioc_type: ioc_type)
      end

      def remove(value)
        trimmed = value.to_s.strip
        @db.run("DELETE FROM watchlist WHERE value IN (?, ?, ?)", [trimmed, trimmed.downcase, trimmed.upcase])
      end

      def find(value, ioc_type: nil)
        return nil unless @db.table_exists?("watchlist")

        row = if ioc_type
                @db.first_row("SELECT * FROM watchlist WHERE ioc_type = ? AND value = ?",
                              [ioc_type.to_s, value.to_s.strip])
              else
                trimmed = value.to_s.strip
                @db.first_row("SELECT * FROM watchlist WHERE value IN (?, ?, ?)",
                              [trimmed, trimmed.downcase, trimmed.upcase])
              end
        row&.to_h
      end

      def all
        return [] unless @db.table_exists?("watchlist")

        @db.select_hashes("SELECT * FROM watchlist ORDER BY last_score DESC, created_at DESC")
      end

      def update_check(id, verdict:, score:, hits:)
        @db.run(<<~SQL, [verdict.to_s, score.to_i, hits.to_i, id])
          UPDATE watchlist
          SET last_verdict = ?, last_score = ?, last_hits = ?, last_checked_at = datetime('now')
          WHERE id = ?
        SQL
      end

      def count
        return 0 unless @db.table_exists?("watchlist")

        @db.count("watchlist")
      end
    end
  end
end
