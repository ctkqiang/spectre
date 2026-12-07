# frozen_string_literal: true

module Spectre
  module Report
    # Human readable triage report (stdout).
    class TextReport
      COLORS = {
        malicious: "\e[31m",
        suspicious: "\e[33m",
        low: "\e[36m",
        clean: "\e[32m",
        unknown: "\e[37m"
      }.freeze
      RESET = "\e[0m"

      def initialize(color: $stdout.tty?)
        @color = color
      end

      # @param result [Spectre::Models::TriageResult]
      def render(result)
        out = []
        out << header(result)
        out << verdict_line(result)
        out << ""
        out << "  Score      : #{result.score}/100"
        out << "  Mode       : #{result.mode}#{result.mode == :live ? '' : ' (no network queries were made)'}"
        out << "  Private    : #{result.private?}"
        out << ""
        out << "  Reasons"
        result.reasons.each { |r| out << "    - #{r}" }
        out << ""
        out.concat(findings_section(result))
        out.concat(geo_section(result))
        out.concat(warnings_section(result))
        out << ""
        out << format("  Completed in %.2f ms", result.elapsed_ms)
        out.join("\n") + "\n"
      end

      private

      def header(result)
        [
          "=" * 72,
          "  SPECTRE IR-OSINT TRIAGE",
          "  target : #{result.ip}",
          "  time   : #{Time.now.utc.strftime('%Y-%m-%d %H:%M:%S UTC')}",
          "=" * 72
        ].join("\n")
      end

      def verdict_line(result)
        level = result.verdict.to_sym
        label = " VERDICT: #{result.verdict.to_s.upcase} "
        label = "#{colorize(label, level)}" if @color
        "  #{label}"
      end

      def findings_section(result)
        out = ["  Cached feed hits (#{result.findings.size})"]
        if result.findings.empty?
          out << "    (none — the local cache has no entry for this IP)"
          return out
        end

        out << format("    %-16s %-14s %-8s %-6s %s", "FEED", "CATEGORY", "WEIGHT", "RAW", "NOTE")
        result.findings.each do |f|
          out << format("    %-16s %-14s %-8s %-6s %s",
                        f.feed_key, f.category, f.contribution,
                        f.raw_score || "-", f.note || "-")
        end
        out
      end

      def geo_section(result)
        geo = result.geo
        return [] unless geo

        rows = []
        rows << ["country", geo.country]
        rows << ["city", geo.city]
        rows << ["network", geo.network]
        rows << ["asn", geo.asn && "#{geo.asn} #{geo.asn_organization}"]
        rows << ["ptr", geo.ptr]
        rows << ["rdap handle", geo.rdap_handle]
        rows << ["rdap created", geo.rdap_created]
        rows << ["sources", geo.sources.uniq.join(", ")]
        rows = rows.reject { |_, v| v.nil? || v.to_s.empty? }
        return [] if rows.empty?

        out = ["", "  Enrichment"]
        rows.each { |k, v| out << format("    %-13s: %s", k, v) }
        out
      end

      def warnings_section(result)
        return [] if result.warnings.empty?

        out = ["", "  Warnings"]
        result.warnings.each { |w| out << "    ! #{w}" }
        out
      end

      def colorize(text, level)
        "#{COLORS.fetch(level, '')}#{text}#{RESET}"
      end
    end
  end
end
