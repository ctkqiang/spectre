# frozen_string_literal: true

module Spectre
  module Store
    # CRUD + sync bookkeeping for the `feeds` table.
    class FeedRepository
      Feed = Struct.new(:id, :source_key, :name, :url, :kind, :category, :weight,
                        :last_sync_at, :last_status, :last_error, :last_count,
                        :total_syncs, :etag, :last_modified, keyword_init: true)

      def initialize(db)
        @db = db
      end

      # Register a source (idempotent). Weight/category come from the source
      # definition so a feed keeps its scoring identity across syncs.
      def register(source)
        binds = [source.key, source.name, source.url, source.kind.to_s,
                 source.category.to_s, source.weight]
        @db.run(<<~SQL, binds)
          INSERT INTO feeds (source_key, name, url, kind, category, weight)
          VALUES (?, ?, ?, ?, ?, ?)
          ON CONFLICT(source_key) DO UPDATE SET
            name = excluded.name,
            url = excluded.url,
            kind = excluded.kind,
            category = excluded.category,
            weight = excluded.weight
        SQL
        find(source.key)
      end

      def find(key)
        row = @db.first_row(
          "SELECT * FROM feeds WHERE source_key = ?", [key]
        )
        row && build(row)
      end

      def all
        @db.select_hashes("SELECT * FROM feeds ORDER BY source_key").map { |r| build(r) }
      end

      def record_success(key, count:, etag: nil, last_modified: nil)
        @db.run(<<~SQL, [count, etag, last_modified, Time.now.utc.strftime("%Y-%m-%d %H:%M:%S"), key])
          UPDATE feeds SET
            last_count     = ?,
            etag           = COALESCE(?, etag),
            last_modified  = COALESCE(?, last_modified),
            last_sync_at   = ?,
            last_status    = 'ok',
            last_error     = NULL,
            total_syncs    = total_syncs + 1
          WHERE source_key = ?
        SQL
      end

      def record_failure(key, error)
        @db.run(<<~SQL, [error.to_s[0, 500], Time.now.utc.strftime("%Y-%m-%d %H:%M:%S"), key])
          UPDATE feeds SET last_status = 'error', last_error = ?, last_sync_at = ?
          WHERE source_key = ?
        SQL
      end

      private

      def build(row)
        row = row.transform_keys(&:to_s)
        attrs = Feed.members.each_with_object({}) { |member, out| out[member] = row[member.to_s] }
        Feed.new(**attrs)
      end
    end
  end
end
