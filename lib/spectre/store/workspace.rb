# frozen_string_literal: true

module Spectre
  module Store
    # Opens the local cache and hands out the repositories that operate on it.
    #
    # One Workspace == one process-wide SQLite handle, shared by sync, triage
    # and every reporter.
    class Workspace
      attr_reader :db, :feeds, :indicators, :enrichment, :attack

      def initialize(config)
        @config = config
        @db = Database.new(config.db_path)
        @feeds = FeedRepository.new(@db)
        @indicators = IndicatorRepository.new(@db)
        @enrichment = EnrichmentRepository.new(@db)
        @attack = AttackRepository.new(@db)
      end

      def open
        @config.ensure_directories!
        @db.open
        self
      end

      def close
        @db.close
        self
      end

      def path = @db.path

      def stats
        open
        {
          db_path: @config.db_path,
          feeds: @db.count("feeds"),
          indicators: @indicators.count,
          hits: @indicators.hits_count,
          enrichment: @enrichment.count,
          attack_techniques: @db.table_exists?("attack_techniques") ? @db.count("attack_techniques") : 0,
          attack_groups: @db.table_exists?("attack_groups") ? @db.count("attack_groups") : 0,
          schema_version: @db.scalar("SELECT COALESCE(MAX(version), 0) FROM schema_migrations")
        }
      end
    end
  end
end
