# frozen_string_literal: true

require "json"
require "optparse"

module Spectre
  module Commands
    # `spectre sweep <cidr|asn> [...]` — sweep an entire IPv4/IPv6 CIDR subnet
    # or cached ASN against the local threat intelligence database in <1 ms.
    class Sweep < Base
      def run(argv)
        return 0 if parse_options(argv) == :help
        error!("no target given. Usage: spectre sweep <cidr|ASnumber>") if argv.empty?

        reports = argv.map { |target| sweep_one(target) }

        if @format == "json"
          stdout.print(JSON.pretty_generate(
            schema: "spectre.sweep.v1",
            generated_at: Time.now.utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
            sweeps: reports
          ) + "\n")
          return 0
        end

        reports.each { |rep| render_text(rep) }
        0
      ensure
        @workspace&.close
      end

      private

      def parse_options(argv)
        help_shown = false
        @limit = 500
        @format = "text"

        parser = OptionParser.new do |o|
          o.banner = "Usage: spectre sweep <cidr|ASnumber> [options]"
          o.on("--limit N", Integer, "Max cached rows to return per sweep (default 500)") { |v| @limit = v }
          o.on("--format FORMAT", %w[text json], "Output format: text or json") { |v| @format = v }
          o.on("-h", "--help", "Show this help") do
            say(o)
            help_shown = true
          end
        end

        parser.parse!(argv)
        help_shown ? :help : :ok
      end

      def sweep_one(target)
        str = target.to_s.strip
        if str.match?(/\AAS?\d+\z/i)
          sweep_asn(str)
        else
          sweep_cidr(str)
        end
      end

      def sweep_cidr(cidr_str)
        ind = Models::Indicator.parse(cidr_str)
        rows = workspace.indicators.find_in_cidr(ind.to_s, limit: @limit)
        build_report(target: ind.to_s, kind: "cidr", rows: rows)
      rescue InvalidIndicator => e
        error!(e.message)
      end

      def sweep_asn(asn_str)
        prefixes = workspace.indicators.prefixes_for_asn(asn_str)
        rows = prefixes.flat_map { |pfx| workspace.indicators.find_in_cidr(pfx, limit: @limit) }
        # Deduplicate by (indicator, feed_key)
        seen = {}
        uniq_rows = rows.select do |r|
          k = [r["indicator"], r["feed_key"]]
          next false if seen[k]

          seen[k] = true
          true
        end
        build_report(target: asn_str.upcase, kind: "asn", rows: uniq_rows, prefixes: prefixes)
      end

      def build_report(target:, kind:, rows:, prefixes: nil)
        scorer = ::Spectre::Triage::Scorer.new
        grouped = rows.group_by { |r| r["indicator"] }

        hits = grouped.map do |indicator_val, feed_rows|
          findings = feed_rows.map do |row|
            Models::Finding.new(
              indicator: indicator_val,
              feed_key: row["feed_key"],
              feed_name: row["feed_name"],
              feed_url: row["feed_url"],
              category: row["category"].to_sym,
              weight: row["weight"].to_i,
              raw_score: row["raw_score"],
              note: row["note"]
            )
          end
          scored = scorer.score(findings)
          {
            indicator: indicator_val,
            verdict: scored[:verdict].to_s,
            score: scored[:score],
            feeds: feed_rows.map { |r| r["feed_key"] }.uniq,
            categories: feed_rows.map { |r| r["category"] }.uniq,
            notes: feed_rows.filter_map { |r| r["note"] }.uniq.first(3)
          }
        end.sort_by { |h| [-h[:score], h[:indicator]] }

        rep = {
          target: target,
          kind: kind,
          matched_indicators: hits.size,
          total_feed_hits: rows.size,
          hits: hits
        }
        rep[:cached_prefixes] = prefixes if prefixes
        rep
      end

      def render_text(rep)
        say("")
        say(ui.section("Subnet / ASN Sweep: #{rep[:target]} (#{rep[:matched_indicators]} flagged indicator(s))"))
        say("")

        if rep[:hits].empty?
          say("  #{theme.paint('No cached indicators overlap this range.', :muted)}")
          say("")
          return
        end

        rows = rep[:hits].map do |h|
          [
            theme.paint(h[:indicator], :bold_white),
            ui.verdict_badge(h[:verdict]),
            ui.score_bar(h[:score], width: 12, level: h[:verdict]),
            h[:feeds].join(", "),
            theme.paint(h[:notes].join("; "), :muted)
          ]
        end

        ui.table(%w[INDICATOR VERDICT SCORE FEEDS NOTES], rows, indent: 2).each { |l| say(l) }
        say("")
      end
    end
  end
end
