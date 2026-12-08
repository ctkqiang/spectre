# frozen_string_literal: true

require "json"
require "optparse"

module Spectre
  module Commands
    # `spectre watch add|remove|list` — manage indicators for ongoing retro-hunting.
    class Watch < Base
      def run(argv)
        return 0 if parse_options(argv) == :help

        action = argv.shift || "list"
        case action.downcase
        when "list"
          list_watched
        when "add"
          error!("usage: spectre watch add <target> [...] [--label TEXT]") if argv.empty?
          engine = ::Spectre::Triage::Engine.new(workspace: workspace, config: config)
          argv.each do |target|
            res = engine.call(target, live: false, resolve: false, record_history: false)
            row = workspace.watchlist.add(
              value: res.target,
              ioc_type: res.ioc_type,
              label: @label,
              verdict: res.verdict,
              score: res.score,
              hits: res.findings.size
            )
            say("  #{ui.status_badge('watching', :ok)} [#{row['ioc_type']}] #{row['value']} (baseline: #{row['last_verdict']} #{row['last_score']}/100)")
          end
          0
        when "remove", "rm", "delete"
          val = argv.shift
          error!("usage: spectre watch remove <target>") unless val
          workspace.watchlist.remove(val)
          say("  #{ui.status_badge('removed', :ok)} #{val}")
          0
        else
          error!("unknown watch action #{action.inspect} (add|remove|list)")
        end
      ensure
        @workspace&.close
      end

      private

      def parse_options(argv)
        help_shown = false
        @format = "text"

        parser = OptionParser.new do |o|
          o.banner = "Usage: spectre watch <add|remove|list> [target ...] [options]"
          o.on("--label TEXT", "Label or incident reference") { |v| @label = v }
          o.on("--format FORMAT", %w[text json], "Output format: text or json") { |v| @format = v }
          o.on("-h", "--help", "Show this help") do
            say(o)
            help_shown = true
          end
        end

        parser.parse!(argv)
        help_shown ? :help : :ok
      end

      def list_watched
        rows = workspace.watchlist.all
        if @format == "json"
          stdout.print(JSON.pretty_generate(count: rows.size, watchlist: rows) + "\n")
          return 0
        end

        say("")
        say(ui.section("Watched Indicators (#{rows.size})"))
        say("")
        if rows.empty?
          say("  #{theme.paint('Watchlist is empty. Use `spectre watch add <target> --label "INC-001"`.', :muted)}")
          say("")
          return 0
        end

        table_rows = rows.map do |r|
          [
            theme.paint(r["value"], :bold_white),
            theme.paint(r["ioc_type"].upcase, :cyan),
            ui.verdict_badge(r["last_verdict"]),
            "#{r['last_score']}/100",
            r["last_hits"].to_s,
            r["label"] || "-"
          ]
        end
        ui.table(%w[TARGET TYPE VERDICT SCORE HITS LABEL], table_rows, indent: 2).each { |l| say(l) }
        say("")
        0
      end
    end
  end
end
