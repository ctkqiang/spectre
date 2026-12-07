# frozen_string_literal: true

module Spectre
  module Report
    # Human readable triage report (stdout).
    #
    # Static-TUI layout: a rounded header panel, a verdict pill with a
    # score bar, then rule-titled sections. Colour turns itself off for
    # pipes, dumb terminals and NO_COLOR, and --no-color forces it off.
    class TextReport
      def initialize(color: nil, width: nil, io: $stdout)
        @color = color.nil? ? UI.enabled?(io) : color
        @width = width || UI.width(io)
        @painter = UI::Painter.new(@color)
      end

      # @param result [Spectre::Models::TriageResult]
      def render(result)
        out = []
        out.concat(header_panel(result))
        out << ""
        out.concat(verdict_line(result))
        out.concat(section("Reasons", result.reasons.map { |r| bullet(r) }))
        out.concat(findings_section(result))
        out.concat(geo_section(result))
        out.concat(warnings_section(result))
        out << ""
        out << footer(result)
        out.join("\n") + "\n"
      end

      private

      def header_panel(result)
        rows = UI.kv(
          [
            ["target", result.ip],
            ["time", Time.now.utc.strftime("%Y-%m-%d %H:%M:%S UTC")],
            ["mode", mode_text(result)]
          ],
          painter: @painter
        )
        UI.box(rows, title: "SPECTRE · IR-OSINT TRIAGE", painter: @painter, min_width: 52)
      end

      def mode_text(result)
        mode = result.mode == :live ? "live" : "offline"
        return "live · RDAP / PTR / Cymru enrichment" if result.mode == :live

        "#{mode} · no network queries were made"
      end

      def verdict_line(result)
        badge = UI.badge(result.verdict.to_s.upcase, verdict: result.verdict.to_s,
                                                      painter: @painter)
        bar = UI.bar(result.score, verdict: result.verdict.to_s, painter: @painter)
        score = @painter.call(format("%3d/100", result.score), :bright_black)
        ["  #{badge}  #{bar}  #{score}"]
      end

      def section(title, lines)
        return [] if lines.empty?

        out = ["", "  #{@painter.call(title, :bold)}"]
        out << "  #{@painter.call('─' * [@width - 4, 20].max, :bright_black)}"
        out.concat(lines)
        out
      end

      def bullet(text)
        "    #{@painter.call(UI::BULLET, :cyan)} #{text}"
      end

      def findings_section(result)
        title = "Cached feed hits (#{result.findings.size})"
        if result.findings.empty?
          return section(title, ["    #{@painter.call('(none)', :bright_black)}"])
        end

        rows = result.findings.map do |f|
          [f.feed_key, f.category.to_s, f.contribution.to_s,
           (f.raw_score || "-").to_s, (f.note || "-").to_s]
        end
        table = UI.table(%w[FEED CATEGORY WEIGHT RAW NOTE], rows,
                         painter: @painter, aligns: %i[left left right right left])
        section(title, table.map { |line| "    #{line}" })
      end

      def geo_section(result)
        geo = result.geo
        return [] unless geo

        rows = [
          ["country", geo.country],
          ["city", geo.city],
          ["network", geo.network],
          ["asn", geo.asn && "#{geo.asn} #{geo.asn_organization}"],
          ["ptr", geo.ptr],
          ["rdap handle", geo.rdap_handle],
          ["rdap created", geo.rdap_created],
          ["sources", geo.sources.uniq.join(", ")]
        ].reject { |_, v| v.nil? || v.to_s.empty? }
        return [] if rows.empty?

        table = UI.kv(rows, painter: @painter)
        section("Enrichment", table.map { |line| "    #{line}" })
      end

      def warnings_section(result)
        return [] if result.warnings.empty?

        lines = result.warnings.map do |w|
          "    #{@painter.call(UI::WARN, :yellow)} #{w}"
        end
        section("Warnings", lines)
      end

      def footer(result)
        mark = @painter.call(UI::CHECK, :green)
        ms = @painter.call(format("%.2f ms", result.elapsed_ms), :bright_black)
        "  #{mark} completed in #{ms}"
      end
    end
  end
end
