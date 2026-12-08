# frozen_string_literal: true

module Spectre
  module Store
    # Persists user-registered custom/private feeds (URLs or local files).
    class CustomFeedRepository
      def initialize(db)
        @db = db
      end

      def add(source_key:, name:, location:, format: "txt", ioc_type: "auto",
              category: "hostile", weight: 30, enabled: true)
        key = source_key.to_s.strip.downcase
        raise UsageError, "feed key must be non-empty" if key.empty?

        binds = [key, name.to_s.strip, location.to_s.strip, format.to_s.downcase,
                 ioc_type.to_s.downcase, category.to_s.downcase, weight.to_i, enabled ? 1 : 0]
        @db.run(<<~SQL, binds)
          INSERT INTO custom_feeds (source_key, name, location, format, ioc_type, category, weight, enabled)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(source_key) DO UPDATE SET
            name     = excluded.name,
            location = excluded.location,
            format   = excluded.format,
            ioc_type = excluded.ioc_type,
            category = excluded.category,
            weight   = excluded.weight,
            enabled  = excluded.enabled
        SQL
        find(key)
      end

      def find(source_key)
        return nil unless @db.table_exists?("custom_feeds")

        row = @db.first_row("SELECT * FROM custom_feeds WHERE source_key = ?", [source_key.to_s.strip.downcase])
        row&.to_h
      end

      def all(only_enabled: false)
        return [] unless @db.table_exists?("custom_feeds")

        sql = only_enabled ? "SELECT * FROM custom_feeds WHERE enabled = 1 ORDER BY source_key" :
                             "SELECT * FROM custom_feeds ORDER BY source_key"
        @db.select_hashes(sql)
      end

      def remove(source_key)
        key = source_key.to_s.strip.downcase
        @db.run("DELETE FROM custom_feeds WHERE source_key = ?", [key])
        @db.run("DELETE FROM feeds WHERE source_key = ?", [key])
      end

      def count
        return 0 unless @db.table_exists?("custom_feeds")

        @db.count("custom_feeds")
      end
    end
  end
end
