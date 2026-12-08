# frozen_string_literal: true

require "optparse"

module Spectre
  module Commands
    # `spectre sync` — download keyless feeds (and optional custom feeds) into SQLite.
    # Supports concurrent HTTP fetching (`--concurrency N`), `--quiet` cron mode,
    # and automatic watchlist retro-hunting after sync.
    class Sync < Base
      DEFAULT_SOURCES = %w[feodo et_compromised cins blocklist_de spamhaus_drop
                           spamhaus_dropv6 tor_exit ipsum firehol_level1
                           tweetfeed_24h sslbl_ja3 threatcluster_combined
                           c2intel_domains c2intel_30d openphish urlabuse_full
                           carpathian_ips carpathian_paths cisa_kev].freeze

      def initialize(http: nil, **kwargs)
        super(**kwargs)
        @http = http
        @concurrency = 1
        @quiet = false
        @retrohunt = true
      end

      def run(argv)
        return 0 if parse_options(argv) == :help

        if @list
          print_source_list
          return 0
        end

        sources = build_sources
        started = Process.clock_gettime(Process::CLOCK_MONOTONIC)

        unless @quiet
          say("")
          say(ui.section("Syncing #{sources.size} threat intelligence source(s)"))
          say("  #{theme.paint('cache:', :muted)} #{config.db_path}")
          say("  #{theme.paint('workers:', :muted)} #{@concurrency}") if @concurrency > 1
          say("")
        end

        results = if @concurrency > 1 && sources.size > 1
                    sync_concurrent(sources)
                  else
                    sources.each_with_index.map do |source, idx|
                      show_progress(idx + 1, sources.size, source.key) unless @quiet
                      sync_one(source)
                    end
                  end

        elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
        print_summary(results, elapsed) unless @quiet

        run_post_sync_retrohunt if @retrohunt && workspace.watchlist.count.positive?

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

      def build_http_for_worker
        @http || Services::HttpClient.new(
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
          o.on("--group NAME", "Sync sources in a category/group (e.g. phishing, c2, scanner)") do |v|
            @group = v
          end
          o.on("--all", "Sync every indicator/IOC feed (excludes large STIX knowledge bases)") { @all = true }
          o.on("--with-kb", "Also sync MITRE ATT&CK (downloads a ~50MB STIX bundle)") { @with_kb = true }
          o.on("--with-custom", "Also sync user-registered custom feeds") { @with_custom = true }
          o.on("--keep-kb", "Keep a raw copy of the ATT&CK bundle in data/kb/") { @keep_kb = true }
          o.on("--force", "Ignore ETag/Last-Modified and re-download everything") { @force = true }
          o.on("--concurrency N", Integer, "Parallel HTTP fetch workers (1-16, default 1)") do |v|
            @concurrency = [[v, 1].max, 16].min
          end
          o.on("-q", "--quiet", "Suppress progress output (ideal for cron)") { @quiet = true }
          o.on("--no-retrohunt", "Skip automatic watchlist retro-hunt after sync") { @retrohunt = false }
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
        error!("--group cannot be combined with --source or --all") if @group && (@sources || @all)
        :ok
      end

      def build_sources
        built_in = resolve_sources.map do |k|
          custom = workspace.custom_feeds.find(k)
          if custom
            ::Spectre::Sources::CustomSource.new(custom)
          else
            ::Spectre::Sources::Registry.build(k)
          end
        end

        if @with_custom || @all
          existing_keys = built_in.map(&:key)
          workspace.custom_feeds.all(only_enabled: true).each do |row|
            next if existing_keys.include?(row["source_key"])

            built_in << ::Spectre::Sources::CustomSource.new(row)
          end
        end

        built_in
      end

      def resolve_sources
        return @sources if @sources
        return ::Spectre::Sources::Registry.by_group(@group).map(&:key) if @group

        if @all
          keys = ::Spectre::Sources::Registry.indicators.map(&:key)
          keys.concat(::Spectre::Sources::Registry.knowledge_bases.map(&:key)) if @with_kb
          return keys
        end

        keys = DEFAULT_SOURCES.dup
        keys << "mitre_attack" if @with_kb
        keys
      end

      # Concurrent HTTP fetch phase + serialized SQLite write phase.
      def sync_concurrent(sources)
        db_mutex = Mutex.new
        queue = Queue.new
        sources.each_with_index { |s, i| queue << [s, i] }
        results = Array.new(sources.size)

        workers = Array.new([@concurrency, sources.size].min) do
          Thread.new do
            worker_http = build_http_for_worker
            loop do
              item = begin
                queue.pop(true)
              rescue ThreadError
                nil
              end
              break unless item

              source, idx = item
              feed = db_mutex.synchronize { workspace.feeds.register(source) }
              fetched = fetch_source(source, feed, worker_http)
              results[idx] = db_mutex.synchronize { persist_fetched(source, feed, fetched) }
            end
          end
        end
        workers.each(&:join)
        results
      end

      def sync_one(source)
        feed = workspace.feeds.register(source)
        fetched = fetch_source(source, feed, http_client)
        clear_progress unless @quiet
        persist_fetched(source, feed, fetched)
      end

      def fetch_source(source, feed, client)
        if source.respond_to?(:local_file?) && source.local_file?
          raise NetworkError, "local feed file not found: #{source.location}" unless File.file?(source.location)

          body = File.read(source.location)
          return { ok: true, response: Services::HttpClient::Response.new(status: 200, body: body, etag: nil, last_modified: nil, not_modified: false) }
        end

        response = client.get(source.url,
                              etag: @force ? nil : feed.etag,
                              last_modified: @force ? nil : feed.last_modified)
        { ok: true, response: response }
      rescue Spectre::Error => e
        { ok: false, error: e }
      end

      def persist_fetched(source, feed, fetched)
        unless fetched[:ok]
          e = fetched[:error]
          workspace.feeds.record_failure(source.key, e.message)
          unless @quiet
            icon = theme.paint(theme.glyph(:err), :red)
            say("  #{icon} #{key_col(source.key)} #{theme.paint("FAILED: #{e.message}", :red)}")
          end
          return { key: source.key, status: "error", error: e.message }
        end

        response = fetched[:response]

        if response.not_modified
          unless @quiet
            icon = theme.paint(theme.glyph(:eq), :cyan)
            say("  #{icon} #{key_col(source.key)} #{theme.paint('unchanged (304)', :muted)}")
          end
          return { key: source.key, status: "not_modified", count: feed.last_count }
        end

        if source.kind == :stix
          stats = ingest_kb(source, response)
          unless @quiet
            icon = theme.paint(theme.glyph(:ok), :green)
            detail = "#{ui.format_number(stats[:techniques])} techniques, #{ui.format_number(stats[:groups])} groups"
            say("  #{icon} #{key_col(source.key)} #{theme.paint(detail, :green)}")
          end
          return { key: source.key, status: "ok", count: stats[:techniques] }
        end

        entries = source.parse(response.body)

        if entries.empty?
          message = "parsed 0 indicators — possible block page or format change"
          workspace.feeds.record_failure(source.key, message)
          unless @quiet
            icon = theme.paint(theme.glyph(:err), :red)
            say("  #{icon} #{key_col(source.key)} #{theme.paint("FAILED: #{message}", :red)}")
          end
          return { key: source.key, status: "error", error: message }
        end

        ip_entries, ioc_entries = partition_entries(source, entries)
        ip_count = if ip_entries.any? || source.ip_capable?
                     workspace.indicators.replace_for_feed(feed.id, ip_entries)
                   else
                     0
                   end
        ioc_count = if ioc_entries.any? || source.ioc_capable?
                      workspace.iocs.replace_for_feed(feed.id, ioc_entries)
                    else
                      0
                    end
        count = ip_count + ioc_count

        workspace.feeds.record_success(source.key, count: count,
                                                   etag: response.etag,
                                                   last_modified: response.last_modified)
        unless @quiet
          icon = theme.paint(theme.glyph(:ok), :green)
          detail = format_count_detail(count, ip_count, ioc_count)
          say("  #{icon} #{key_col(source.key)} #{theme.paint(detail, :green)}")
        end
        { key: source.key, status: "ok", count: count }
      rescue Spectre::Error => e
        workspace.feeds.record_failure(source.key, e.message)
        unless @quiet
          icon = theme.paint(theme.glyph(:err), :red)
          say("  #{icon} #{key_col(source.key)} #{theme.paint("FAILED: #{e.message}", :red)}")
        end
        { key: source.key, status: "error", error: e.message }
      end

      def run_post_sync_retrohunt
        report = Retrohunt.evaluate(workspace: workspace, config: config)
        return if report[:escalations].empty?

        lines = report[:escalations].map do |e|
          "#{e[:value]} (#{e[:ioc_type]}): #{e[:previous_verdict]} (#{e[:previous_score]}) -> #{e[:current_verdict]} (#{e[:current_score]}) [#{e[:feeds].join(', ')}]"
        end
        ui.callout(lines, title: "WATCHLIST RETRO-HUNT ALERT (#{lines.size})", style: :error, indent: 2).each { |l| say(l) }
        say("")
      end

      def partition_entries(source, entries)
        ip_entries = []
        ioc_entries = []

        entries.each do |e|
          etype = (e.type || source.kind).to_sym
          if %i[ip cidr].include?(etype)
            ip_entries << e
          else
            ioc_entries << (e.type ? e : ::Spectre::Sources::Entry.new(value: e.value, type: etype, score: e.score, note: e.note))
          end
        end

        [ip_entries, ioc_entries]
      end

      def format_count_detail(total, ip_count, ioc_count)
        if ip_count.positive? && ioc_count.positive?
          "#{ui.format_number(total)} indicators (#{ui.format_number(ip_count)} IP, #{ui.format_number(ioc_count)} IOC)"
        else
          "#{ui.format_number(total)} indicators"
        end
      end

      def key_col(key)
        theme.paint(ui.pad_right(key, 24), :bold_white)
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
        say(ui.section("Available Threat Intelligence Sources (#{::Spectre::Sources::Registry.all.size})"))
        say("")

        ::Spectre::Sources::Registry.all.group_by(&:group).each do |group_name, sources|
          say("  #{theme.paint(group_name, :bold_cyan)}")
          rows = sources.map do |source|
            kind_style = source.kind == :stix ? :magenta : :cyan
            [
              theme.paint(source.key, :bold_white),
              theme.paint(source.format.to_s.upcase, kind_style),
              source.ioc_types.map(&:to_s).join(", "),
              theme.paint(source.frequency.to_s, :muted),
              source.weight.positive? ? "+#{source.weight}" : "-",
              theme.paint(source.url, :muted)
            ]
          end
          ui.table(["KEY", "FORMAT", "IOC TYPES", "FREQ", "WEIGHT", "URL"], rows,
                   align: %i[left left left left right left], indent: 4).each { |l| say(l) }
          say("")
        end
      end
    end
  end
end
