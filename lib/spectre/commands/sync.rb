# frozen_string_literal: true

require "optparse"

module Spectre
  module Commands
    # `spectre sync` — download keyless feeds and normalize them into SQLite.
    #
    # Every source declares itself; sync only knows how to register a feed,
    # fetch it (with conditional-request headers), parse it and replace the
    # feed's rows. A failing source never aborts the run.
    class Sync < Base
      DEFAULT_SOURCES = %w[feodo et_compromised cins blocklist_de spamhaus_drop
                           spamhaus_dropv6 tor_exit ipsum firehol_level1].freeze

      # +http+ exists so tests (and embedders) can inject a stub transport;
      # production runs always build a real HttpClient.
      def initialize(http: nil, **kwargs)
        super(**kwargs)
        @http = http
      end

      def run(argv)
        parse_options(argv)

        if @list
          print_source_list
          return 0
        end

        keys = resolve_sources
        sources = keys.map { |k| ::Spectre::Sources::Registry.build(k) }

        say("")
        say("  #{rule("Syncing #{sources.size} source(s)")}")
        say("  #{painter.call(config.db_path, :bright_black)}")
        say("")

        results = sources.map { |source| sync_one(source) }
        print_summary(results)

        failed = results.count { |r| r[:status] == "error" }
        return 1 if failed == results.size && !results.empty?

        0
      ensure
        @workspace&.close
      end

      private

      def http_client
        @http ||= Services::HttpClient.new(
          timeout: @timeout || config.timeout,
          user_agent: config.user_agent
        )
      end

      def parse_options(argv)
        parser = OptionParser.new do |o|
          o.banner = "Usage: spectre sync [options]"
          o.on("--source KEYS", "Comma separated source keys (see `spectre sources`)") do |v|
            @sources = v.split(",").map(&:strip).reject(&:empty?)
          end
          o.on("--all", "Sync every indicator feed (excludes large knowledge bases)") { @all = true }
          o.on("--with-kb", "Also sync MITRE ATT&CK (downloads a ~50MB STIX bundle)") { @with_kb = true }
          o.on("--keep-kb", "Keep a raw copy of the ATT&CK bundle in data/kb/") { @keep_kb = true }
          o.on("--force", "Ignore ETag/Last-Modified and re-download everything") { @force = true }
          o.on("--list", "List available sources and exit") { @list = true }
          o.on("--timeout N", Integer, "Per-request timeout in seconds (default #{config.timeout})") do |v|
            @timeout = v
          end
          o.on("-h", "--help", "Show this help") do
            say(o)
            throw :help_shown
          end
        end

        catch(:help_shown) { parser.parse!(argv) }
        error!("unexpected arguments: #{argv.join(' ')}") if argv.any?
        error!("--source and --all are mutually exclusive") if @sources && @all
      end

      def resolve_sources
        return @sources if @sources

        if @all
          keys = ::Spectre::Sources::Registry.indicators.map(&:key)
          keys.concat(::Spectre::Sources::Registry.knowledge_bases.map(&:key)) if @with_kb
          return keys
        end

        keys = DEFAULT_SOURCES.dup
        keys << "mitre_attack" if @with_kb
        keys
      end

      def sync_one(source)
        feed = workspace.feeds.register(source)

        response = http_client.get(source.url,
                                   etag: @force ? nil : feed.etag,
                                   last_modified: @force ? nil : feed.last_modified)

        if response.not_modified
          say(sync_line(UI::SKIP, :bright_black, source.key, "unchanged (304)"))
          return { key: source.key, status: "not_modified", count: feed.last_count }
        end

        if source.kind == :stix
          stats = ingest_kb(source, response)
          say(sync_line(UI::OK, :green, source.key,
                        "#{stats[:techniques]} techniques, #{stats[:groups]} groups"))
          return { key: source.key, status: "ok", count: stats[:techniques] }
        end

        entries = source.parse(response.body)

        if entries.empty?
          # A 200 that parses to nothing is almost always a block page or a
          # changed format — fail before touching the cache so a good local
          # copy is never wiped by a bad upstream response.
          message = "parsed 0 indicators — possible block page or format change"
          workspace.feeds.record_failure(source.key, message)
          say(sync_line(UI::FAIL, :red, source.key, "FAILED: #{message}"))
          return { key: source.key, status: "error", error: message }
        end

        count = workspace.indicators.replace_for_feed(feed.id, entries)
        workspace.feeds.record_success(source.key, count: count,
                                                   etag: response.etag,
                                                   last_modified: response.last_modified)
        say(sync_line(UI::OK, :green, source.key, "#{count} indicators"))
        { key: source.key, status: "ok", count: count }
      rescue Spectre::Error => e
        workspace.feeds.record_failure(source.key, e.message)
        say(sync_line(UI::FAIL, :red, source.key, "FAILED: #{e.message}"))
        { key: source.key, status: "error", error: e.message }
      end

      def sync_line(glyph, color, key, detail)
        "  #{painter.call(glyph, color)} #{painter.call(key.ljust(16), :bold)} #{detail}"
      end

      def ingest_kb(source, response)
        parsed = source.parse(response.body)
        if @keep_kb
          FileUtils.mkdir_p(File.dirname(config.kb_path))
          File.write(config.kb_path, response.body)
        end

        workspace.attack.replace_all(**parsed)
        workspace.feeds.record_success(source.key, count: parsed[:techniques].size,
                                                   etag: response.etag,
                                                   last_modified: response.last_modified)
        { techniques: parsed[:techniques].size, groups: parsed[:groups].size }
      end

      def print_summary(results)
        ok = results.count { |r| r[:status] == "ok" }
        skipped = results.count { |r| r[:status] == "not_modified" }
        failed = results.count { |r| r[:status] == "error" }

        say("")
        say("  #{rule('Summary')}")
        parts = [
          painter.call("#{ok} updated", failed.zero? ? :green : :yellow),
          painter.call("#{skipped} unchanged", :bright_black),
          painter.call("#{failed} failed", failed.zero? ? :bright_black : :red)
        ]
        say("  #{parts.join(painter.call(' · ', :bright_black))}")
        say("  #{painter.call('cache', :bright_black)} #{config.db_path}")
      end

      def print_source_list
        headers = %w[KEY KIND WEIGHT URL]
        rows = ::Spectre::Sources::Registry.all.map do |source|
          [source.key, source.kind.to_s, source.weight.to_s, source.url]
        end
        UI.table(headers, rows, painter: painter).each { |line| say("  #{line}") }
      end
    end
  end
end
