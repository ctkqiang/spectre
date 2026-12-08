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
        return 0 if parse_options(argv) == :help

        if @list
          print_source_list
          return 0
        end

        keys = resolve_sources
        sources = keys.map { |k| ::Spectre::Sources::Registry.build(k) }
        started = Process.clock_gettime(Process::CLOCK_MONOTONIC)

        say("")
        say(ui.section("Syncing #{sources.size} threat intelligence source(s)"))
        say("  #{theme.paint('cache:', :muted)} #{config.db_path}")
        say("")

        results = sources.each_with_index.map do |source, idx|
          show_progress(idx + 1, sources.size, source.key)
          sync_one(source)
        end

        elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
        print_summary(results, elapsed)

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
        help_shown = false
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
            help_shown = true
          end
        end

        parser.parse!(argv)
        return :help if help_shown

        error!("unexpected arguments: #{argv.join(' ')}") if argv.any?
        error!("--source and --all are mutually exclusive") if @sources && @all
        :ok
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

        clear_progress

        if response.not_modified
          icon = theme.paint(theme.glyph(:eq), :cyan)
          say(format("  %s %-18s %s", icon, theme.paint(source.key, :bold_white),
                     theme.paint("unchanged (304)", :muted)))
          return { key: source.key, status: "not_modified", count: feed.last_count }
        end

        if source.kind == :stix
          stats = ingest_kb(source, response)
          icon = theme.paint(theme.glyph(:ok), :green)
          detail = "#{ui.format_number(stats[:techniques])} techniques, #{ui.format_number(stats[:groups])} groups"
          say(format("  %s %-18s %s", icon, theme.paint(source.key, :bold_white), theme.paint(detail, :green)))
          return { key: source.key, status: "ok", count: stats[:techniques] }
        end

        entries = source.parse(response.body)

        if entries.empty?
          # A 200 that parses to nothing is almost always a block page or a
          # changed format — fail before touching the cache so a good local
          # copy is never wiped by a bad upstream response.
          message = "parsed 0 indicators — possible block page or format change"
          workspace.feeds.record_failure(source.key, message)
          icon = theme.paint(theme.glyph(:err), :red)
          say(format("  %s %-18s %s", icon, theme.paint(source.key, :bold_white),
                     theme.paint("FAILED: #{message}", :red)))
          return { key: source.key, status: "error", error: message }
        end

        count = workspace.indicators.replace_for_feed(feed.id, entries)
        workspace.feeds.record_success(source.key, count: count,
                                                   etag: response.etag,
                                                   last_modified: response.last_modified)
        icon = theme.paint(theme.glyph(:ok), :green)
        say(format("  %s %-18s %s", icon, theme.paint(source.key, :bold_white),
                   theme.paint("#{ui.format_number(count)} indicators", :green)))
        { key: source.key, status: "ok", count: count }
      rescue Spectre::Error => e
        clear_progress
        workspace.feeds.record_failure(source.key, e.message)
        icon = theme.paint(theme.glyph(:err), :red)
        say(format("  %s %-18s %s", icon, theme.paint(source.key, :bold_white),
                   theme.paint("FAILED: #{e.message}", :red)))
        { key: source.key, status: "error", error: e.message }
      end

      def show_progress(index, total, key)
        return unless theme.tty?

        stdout.print("\r\e[2K  #{theme.paint("[#{index}/#{total}]", :accent)} Fetching #{theme.paint(key, :bold_white)}...")
        stdout.flush
      end

      def clear_progress
        return unless theme.tty?

        stdout.print("\r\e[2K")
        stdout.flush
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

      def print_summary(results, elapsed)
        ok = results.count { |r| r[:status] == "ok" }
        skipped = results.count { |r| r[:status] == "not_modified" }
        failed = results.count { |r| r[:status] == "error" }
        total_indicators = results.select { |r| r[:status] == "ok" }.sum { |r| r[:count].to_i }

        border = failed.positive? ? :yellow : :green
        status_parts = [
          theme.paint("#{ok} updated", :bold_green),
          theme.paint("#{skipped} unchanged", :cyan),
          theme.paint("#{failed} failed", failed.positive? ? :bold_red : :muted)
        ]

        sep = theme.paint(theme.unicode? ? "  •  " : "  |  ", :muted)
        lines = [
          "#{theme.paint('Result :', :muted)} #{status_parts.join(sep)}",
          "#{theme.paint('Loaded :', :muted)} #{ui.format_number(total_indicators)} records in #{format('%.2fs', elapsed)}",
          "#{theme.paint('Cache  :', :muted)} #{theme.paint(config.db_path, :muted)}"
        ]

        say("")
        say(ui.panel(lines, title: theme.paint("SYNC SUMMARY", :brand), border_style: border))
        say("")
      end

      def print_source_list
        say("")
        say(ui.section("Available Threat Intelligence Sources"))
        say("")
        rows = ::Spectre::Sources::Registry.all.map do |source|
          kind_style = source.kind == :stix ? :magenta : :cyan
          [
            theme.paint(source.key, :bold_white),
            theme.paint(source.kind.to_s, kind_style),
            source.weight.to_s,
            theme.paint(source.url, :muted)
          ]
        end
        ui.table(%w[KEY KIND WEIGHT URL], rows, align: %i[left left right left]).each { |l| say(l) }
        say("")
      end
    end
  end
end
