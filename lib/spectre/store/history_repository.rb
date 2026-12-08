# frozen_string_literal: true

module Spectre
  module Store
    # Records triage snapshots so analysts can inspect timelines and verdict diffs.
    class HistoryRepository
      def initialize(db)
        @db = db
      end

      def record(ioc_type:, value:, verdict:, score:, hits_count:, feeds: [], mode: :offline)
        return unless @db.table_exists?("triage_history")

        binds = [ioc_type.to_s, value.to_s, verdict.to_s, score.to_i, hits_count.to_i,
                 Array(feeds).join(","), mode.to_s]
        @db.run(<<~SQL, binds)
          INSERT INTO triage_history (ioc_type, value, verdict, score, hits_count, feeds, mode)
          VALUES (?, ?, ?, ?, ?, ?, ?)
        SQL
      end

      def for_value(value, limit: 50)
        return [] unless @db.table_exists?("triage_history")

        trimmed = value.to_s.strip
        @db.select_hashes(<<~SQL, [trimmed, trimmed.downcase, trimmed.upcase, limit.to_i])
          SELECT * FROM triage_history
          WHERE value IN (?, ?, ?)
          ORDER BY triaged_at DESC, id DESC
          LIMIT ?
        SQL
      end

      def recent(limit: 25)
        return [] unless @db.table_exists?("triage_history")

        @db.select_hashes(<<~SQL, [limit.to_i])
          SELECT * FROM triage_history
          ORDER BY triaged_at DESC, id DESC
          LIMIT ?
        SQL
      end

      def count
        return 0 unless @db.table_exists?("triage_history")

        @db.count("triage_history")
      end
    end
  end
end
