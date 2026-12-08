# frozen_string_literal: true

module Spectre
  module Store
    # Owns the SQLite connection and the schema.
    #
    # The database is the *only* durable state Spectre keeps. Every threat feed,
    # every geolocation row and every live lookup is written here so that a
    # subsequent triage never has to touch the network.
    class Database
      SCHEMA_VERSION = 3

      attr_reader :path, :connection

      def initialize(path)
        @path = path
        @connection = nil
        @statements = {}
      end

      def open
        return self if @connection

        require "sqlite3"
        FileUtils.mkdir_p(File.dirname(@path))
        @connection = SQLite3::Database.new(@path)
        @connection.results_as_hash = true
        @connection.busy_timeout = 5_000
        @connection.execute("PRAGMA journal_mode = WAL")
        @connection.execute("PRAGMA foreign_keys = ON")
        @connection.execute("PRAGMA synchronous = NORMAL")
        migrate
        self
      rescue SQLite3::Exception => e
        raise StoreError, "cannot open database #{@path}: #{e.message}"
      end

      def close
        @statements.each_value(&:close) rescue nil
        @statements.clear
        @connection&.close
        @connection = nil
        self
      end

      def rows(sql, binds = [])
        open
        stmt = statement_for(sql)
        # NOTE: never ResultSet#close here — in sqlite3 2.x that closes the
        # statement itself. #execute resets it, so it stays reusable.
        (binds.empty? ? stmt.execute : stmt.execute(*binds)).to_a
      rescue SQLite3::Exception => e
        raise StoreError, "query failed: #{e.message}"
      end

      def first_row(sql, binds = [])
        rows(sql, binds).first
      end

      # First column of the first row (rows are hashes under sqlite3 2.x).
      def scalar(sql, binds = [])
        row = first_row(sql, binds)
        row.nil? ? nil : row.values.first
      end

      def run(sql, binds = [])
        open
        @connection.execute(sql, binds)
      end

      def transaction(&block)
        open
        @connection.transaction(&block)
      end

      def query(sql, binds = [])
        open
        @connection.execute(sql, binds).map { |r| r }
      end

      # Rows come back as hashes (results_as_hash is on for the connection).
      def select_hashes(sql, binds = [])
        rows(sql, binds).map(&:to_h)
      end

      def table_exists?(name)
        !first_row(
          "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
          [name]
        ).nil?
      end

      def count(table)
        scalar("SELECT COUNT(*) FROM #{table}")
      end

      # Cheap emptiness probe — used on the triage hot path where COUNT(*)
      # over 150k+ indicators would dominate the runtime.
      def any_row?(table)
        !scalar("SELECT 1 FROM #{table} LIMIT 1").nil?
      end

      def migrate
        run(<<~SQL)
          CREATE TABLE IF NOT EXISTS schema_migrations (
            version    INTEGER PRIMARY KEY,
            applied_at TEXT NOT NULL DEFAULT (datetime('now'))
          )
        SQL

        current = scalar("SELECT COALESCE(MAX(version), 0) FROM schema_migrations")
        return if current >= SCHEMA_VERSION

        schema = Schema.new(self)
        if current < 1
          schema.apply_v1
          run("INSERT OR IGNORE INTO schema_migrations (version) VALUES (?)", [1])
        end
        if current < 2
          schema.apply_v2
          run("INSERT OR IGNORE INTO schema_migrations (version) VALUES (?)", [2])
        end
        if current < 3
          schema.apply_v3
          run("INSERT OR IGNORE INTO schema_migrations (version) VALUES (?)", [3])
        end
      end

      private

      # Prepared-statement cache: the triage hot path runs the same handful of
      # SELECTs thousands of times, and re-preparing each one dominates the
      # latency. Only read statements are cached; writes go through #run.
      def statement_for(sql)
        @statements[sql] ||= @connection.prepare(sql)
      end
    end
  end
end
