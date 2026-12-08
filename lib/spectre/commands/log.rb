# frozen_string_literal: true

require "json"
require "optparse"

module Spectre
  module Commands
    # `spectre log <file>` — correlate Zeek (conn/dns/ssl/http TSV/JSON) and
    # Suricata (eve.json) logs offline against local IP, domain, JA3, and URI path feeds.
    class Log < Base
      def run(argv)
        return 0 if parse_options(argv) == :help
        error!("no log file given. Usage: spectre log <file> [--type auto|zeek|suricata]") if argv.empty?

        path = argv.first
        error!("file not found: #{path}") unless File.file?(path)

        parsed = Services::LogParser.new.parse(File.read(path), format: @log_type)
        engine = ::Spectre::Triage::Engine.new(workspace: workspace, config: config)

        entries = parsed.counts.map do |(ioc_type, value), occurrences|
          res = engine.call(value, live: false, resolve: false, type_hint: ioc_type, record_history: false)
          { result: res, occurrences: occurrences }
        end

        entries.sort_by! { |e| [-e[:result].score, -e[:occurrences], e[:result].target] }
        visible = @only_hits ? entries.select { |e| !e[:result].findings.empty? } : entries

        if @format == "json"
          payload = {
            schema: "spectre.log_triage.v1",
            file: path,
            detected_format: parsed.format.to_s,
            events_parsed: parsed.events_parsed,
            unique_iocs: entries.size,
            flagged_iocs: entries.count { |e| !e[:result].findings.empty? },
            results: visible.map { |e| e[:result].to_h.merge(occurrences: e[:occurrences]) }
          }
          stdout.print(JSON.pretty_generate(payload) + "\n")
          return 0
        end

        render_text(path, parsed, visible, total_iocs: entries.size)
        0
      ensure
        @workspace&.close
      end

      private

      def parse_options(argv)
        help_shown = false
        @log_type = :auto
        @format = "text"
        @only_hits = false

        parser = OptionParser.new do |o|
          o.banner = "Usage: spectre log <file> [options]"
          o.on("--type FORMAT", %w[auto zeek suricata], "Log format: auto (default), zeek, suricata") { |v| @log_type = v.to_sym }
          o.on("--only-hits", "Only show indicators with threat feed hits") { @only_hits = true }
          o.on("--defang", "Defang indicators in output") { @defang = true }
          o.on("--format FORMAT", %w[text json], "Output format: text or json") { |v| @format = v }
          o.on("-h", "--help", "Show this help") do
            say(o)
            help_shown = true
          end
        end

        parser.parse!(argv)
        help_shown ? :help : :ok
      end

      def render_text(path, parsed, entries, total_iocs:)
        say("")
        say(ui.section("Network Log Correlation: #{File.basename(path)}"))
        say("  #{theme.paint("format: #{parsed.format} • events: #{parsed.events_parsed} • unique IOCs: #{total_iocs}", :muted)}")
        say("")

        if entries.empty?
          say("  #{theme.paint('No matching IOCs found.', :muted)}")
          say("")
          return
        end

        rows = entries.map do |e|
          r = e[:result]
          target_str = @defang ? Services::Defang.defang(r.target) : r.target
          [
            theme.paint(target_str, :bold_white),
            theme.paint(r.ioc_type.to_s.upcase, :cyan),
            e[:occurrences].to_s,
            ui.verdict_badge(r.verdict),
            ui.score_bar(r.score, width: 10, level: r.verdict),
            r.feeds.join(", ")
          ]
        end

        ui.table(%w[TARGET TYPE EVENTS VERDICT SCORE FEEDS], rows,
                 align: %i[left left right left left left], indent: 2).each { |l| say(l) }
        say("")
      end
    end
  end
end
