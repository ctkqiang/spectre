# frozen_string_literal: true

module Spectre
  module Store
    # Opens the local cache and hands out the repositories that operate on it.
    #
    # One Workspace == one process-wide SQLite handle, shared by sync, triage
    # and every reporter.
    class Workspace
      attr_reader :db, :feeds, :indicators, :iocs, :enrichment, :attack,
                  :allowlist, :custom_feeds, :cases, :watchlist, :history

      def initialize(config)
        @config = config
        @db = Database.new(config.db_path)
        @feeds = FeedRepository.new(@db)
        @indicators = IndicatorRepository.new(@db)
        @iocs = IocRepository.new(@db)
        @enrichment = EnrichmentRepository.new(@db)
        @attack = AttackRepository.new(@db)
        @allowlist = AllowlistRepository.new(@db)
        @custom_feeds = CustomFeedRepository.new(@db)
        @cases = CaseRepository.new(@db)
        @watchlist = WatchlistRepository.new(@db)
        @history = HistoryRepository.new(@db)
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
          iocs: @iocs.count,
          ioc_hits: @iocs.hits_count,
          iocs_by_type: @iocs.counts_by_type,
          enrichment: @enrichment.count,
          attack_techniques: @db.table_exists?("attack_techniques") ? @db.count("attack_techniques") : 0,
          attack_groups: @db.table_exists?("attack_groups") ? @db.count("attack_groups") : 0,
          allowlist: @allowlist.count,
          custom_feeds: @custom_feeds.count,
          cases: @cases.count,
          watchlist: @watchlist.count,
          triage_history: @history.count,
          schema_version: @db.scalar("SELECT COALESCE(MAX(version), 0) FROM schema_migrations")
        }
      end
    end
  end
end
