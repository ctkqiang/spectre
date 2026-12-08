# frozen_string_literal: true

require "optparse"

module Spectre
  module Commands
    # `spectre triage <ip|url> [...]` — offline by default, `--live` to enrich.
    class Triage < Base
      VERDICT_ORDER = %w[unknown clean low suspicious malicious].freeze

      def initialize(url_resolver: nil, **kwargs)
        super(**kwargs)
        @url_resolver = url_resolver || Services::UrlResolver.new
      end

      def run(argv)
        return 0 if parse_options(argv) == :help

        targets = collect_targets(argv)
        error!("no target given. Usage: spectre triage <ip|url> [--live]") if targets.empty?

        engine = ::Spectre::Triage::Engine.new(
          workspace: workspace,
          config: config,
          url_resolver: @url_resolver
        )
        reporter = build_reporter
        results = triage_targets(engine, targets)

        render_results(reporter, results)

        results.map { |result| exit_code_for(result) }.max || 0
      rescue InvalidIndicator => e
        error!(e.message)
      ensure
        @workspace&.close
      end

      private

      def triage_targets(engine, targets)
        targets.flat_map do |target|
          if @all_ips && @url_resolver.url?(target)
            ips = @url_resolver.resolve_all(target)
            ips.map do |ip|
              engine.call(ip, live: @live, refresh: @refresh, source_url: target.to_s.strip, resolved_ips: ips)
            end
          else
            [engine.call(target, live: @live, refresh: @refresh)]
          end
        end
      end

      def render_results(reporter, results)
        if reporter.is_a?(Report::JsonReport)
          payload = results.size == 1 ? reporter.render(results.first) : reporter.render_many(results)
          stdout.print(payload)
          return
        end

        if @compact
          stdout.print(reporter.render_summary(results))
        else
          results.each { |result| stdout.print(reporter.render(result)) }
          stdout.print(reporter.render_summary(results)) if results.size > 1
        end
      end

      def parse_options(argv)
        help_shown = false
        parser = OptionParser.new do |o|
          o.banner = "Usage: spectre triage <ip|url> [options]"
          o.on("--live", "Allow network enrichment (RDAP, PTR, Team Cymru ASN)") { @live = true }
          o.on("--refresh", "Force fresh live lookups even if cached (implies --live)") do
            @live = true
            @refresh = true
          end
          o.on("--all-ips", "When given a URL, triage every resolved IP address") { @all_ips = true }
          o.on("--format FORMAT", %w[text json], "Output format: text (default) or json") do |v|
            @format = v
          end
          o.on("-c", "--compact", "Show a compact summary table (great for bulk IPs)") { @compact = true }
          o.on("--file PATH", "Read targets (one IP or URL per line) from a file") { |v| @file = v }
          o.on("--fail-on VERDICT", %w[low suspicious malicious],
               "Exit 1 when the verdict reaches this level") { |v| @fail_on = v }
          o.on("--no-color", "Disable ANSI colours") { @no_color = true }
          o.on("--color", "Force ANSI colours") { @force_color = true }
          o.on("-h", "--help", "Show this help") do
            say(o)
            help_shown = true
          end
        end

        parser.parse!(argv)
        help_shown ? :help : :ok
      end

      def collect_targets(argv)
        targets = argv.dup
        if @file
          error!("cannot combine --file with inline targets") unless targets.empty?
          error!("cannot read #{@file}") unless File.file?(@file)

          targets = File.readlines(@file, chomp: true)
                        .map { |l| l.sub(/#.*/, "").strip }
                        .reject(&:empty?)
        end
        targets
      end

      def build_reporter
        return Report::JsonReport.new if @format == "json"

        color_pref = if @no_color
                       false
                     elsif @force_color
                       true
                     else
                       options[:color]
                     end
        report_theme = UI::Theme.new(io: stdout, color: color_pref)
        Report::TextReport.new(theme: report_theme)
      end

      def exit_code_for(result)
        return 0 unless @fail_on

        VERDICT_ORDER.index(result.verdict.to_s) >= VERDICT_ORDER.index(@fail_on) ? 1 : 0
      end
    end
  end
end
