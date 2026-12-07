# frozen_string_literal: true

require "optparse"

module Spectre
  module Commands
    # `spectre triage <ip> [...]` — offline by default, `--live` to enrich.
    class Triage < Base
      VERDICT_ORDER = %w[unknown clean low suspicious malicious].freeze

      def run(argv)
        parse_options(argv)
        targets = collect_targets(argv)
        error!("no target given. Usage: spectre triage <ip> [--live]") if targets.empty?

        engine = ::Spectre::Triage::Engine.new(workspace: workspace, config: config)
        reporter = build_reporter
        results = []

        targets.each do |target|
          results << engine.call(target, live: @live, refresh: @refresh)
        end

        if reporter.is_a?(Report::JsonReport)
          payload = results.size == 1 ? reporter.render(results.first) : reporter.render_many(results)
          stdout.print(payload)
        else
          results.each { |result| stdout.print(reporter.render(result)) }
        end

        results.map { |result| exit_code_for(result) }.max || 0
      rescue InvalidIndicator => e
        error!(e.message)
      ensure
        @workspace&.close
      end

      private

      def parse_options(argv)
        parser = OptionParser.new do |o|
          o.banner = "Usage: spectre triage <ip> [options]"
          o.on("--live", "Allow network enrichment (RDAP, PTR, Team Cymru ASN)") { @live = true }
          o.on("--refresh", "Force fresh live lookups even if cached (implies --live)") do
            @live = true
            @refresh = true
          end
          o.on("--format FORMAT", %w[text json], "Output format: text (default) or json") do |v|
            @format = v
          end
          o.on("--file PATH", "Read targets (one IP per line) from a file") { |v| @file = v }
          o.on("--fail-on VERDICT", %w[low suspicious malicious],
               "Exit 1 when the verdict reaches this level") { |v| @fail_on = v }
          o.on("--no-color", "Disable ANSI colours") { @no_color = true }
          o.on("-h", "--help", "Show this help") do
            say(o)
            throw :help_shown
          end
        end

        catch(:help_shown) { parser.parse!(argv) }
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
        if @format == "json"
          Report::JsonReport.new
        else
          # nil colour = auto-detect against the command's own stdout
          # (tty + NO_COLOR + TERM=dumb); --no-color forces it off.
          Report::TextReport.new(color: @no_color ? false : nil, io: stdout)
        end
      end

      def exit_code_for(result)
        return 0 unless @fail_on

        VERDICT_ORDER.index(result.verdict.to_s) >= VERDICT_ORDER.index(@fail_on) ? 1 : 0
      end
    end
  end
end
