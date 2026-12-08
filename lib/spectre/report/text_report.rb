# frozen_string_literal: true

module Spectre
  module Report
    # Human-readable triage report (styled terminal output with clean non-TTY fallback).
    class TextReport
      CATEGORY_STYLES = {
        "c2"         => :bold_red,
        "botnet_c2"  => :bold_red,
        "hostile"    => :red,
        "hijacked"   => :red,
        "scanner"    => :yellow,
        "aggregated" => :yellow,
        "anonymizer" => :cyan
      }.freeze

      def initialize(color: nil, theme: nil, io: $stdout)
        @theme = theme || UI::Theme.new(io: io, color: color)
        @ui = UI::Renderer.new(theme: @theme)
      end

      # @param result [Spectre::Models::TriageResult]
      def render(result)
        out = [""]
        out << summary_card(result)
        out.concat(reasons_section(result))
        out.concat(findings_section(result))
        out.concat(geo_section(result))
        out.concat(warnings_section(result))
        out << ""
        out.join("\n") + "\n"
      end

      # Compact summary table for multi-IP triage runs.
      # @param results [Array<Spectre::Models::TriageResult>]
      def render_summary(results)
        return "" if results.empty?

        out = [""]
        out << @ui.section("Batch Triage Summary (#{results.size} targets)")
        out << ""

        rows = results.map do |r|
          location = format_short_geo(r.geo)
          [
            @theme.paint(r.ip, :bold_white),
            @ui.verdict_badge(r.verdict),
            @ui.score_bar(r.score, width: 12, level: r.verdict),
            r.findings.size.to_s,
            location
          ]
        end

        out.concat(@ui.table(
                     %w[TARGET VERDICT SCORE HITS CONTEXT],
                     rows,
                     align: %i[left left left right left],
                     indent: 2
                   ))

        counts = verdict_counts(results)
        out << ""
        out << "  #{counts}"
        out << ""
        out.join("\n") + "\n"
      end

      private

      def summary_card(result)
        level = result.verdict.to_sym
        border = border_color_for(level)
        timestamp = Time.now.utc.strftime("%Y-%m-%d %H:%M:%S UTC")
        addr_kind = address_description(result)
        timing = format("%.2f ms", result.elapsed_ms)
        mode_note = result.live? ? "live enrichment" : "no network queries"

        meta_sep = @theme.paint(@theme.unicode? ? " • " : " | ", :muted)
        meta_line = [
          @theme.paint(addr_kind, result.private? ? :cyan : :white),
          @theme.paint(mode_note, :muted),
          @theme.paint(timing, :muted),
          @theme.paint(timestamp, :muted)
        ].join(meta_sep)

        lines = [
          kv_line("Target", @theme.paint(result.ip, :bold_white))
        ]
        lines << kv_line("Source", @theme.paint(result.source_url, :cyan)) if result.source_url
        lines.concat([
          kv_line("Verdict", @ui.verdict_badge(result.verdict)),
          kv_line("Score", @ui.score_bar(result.score, width: 22, level: level)),
          :divider,
          meta_line
        ])

        @ui.panel(
          lines,
          title: @theme.paint("SPECTRE TRIAGE", :brand),
          right_title: @ui.mode_badge(result.mode),
          border_style: border
        )
      end

      def reasons_section(result)
        return [] if result.reasons.empty?

        bullet = @theme.paint(@theme.glyph(:bullet), :accent)
        out = ["", @ui.section("Assessment")]
        result.reasons.each do |reason|
          out << "    #{bullet} #{reason}"
        end
        out
      end

      def findings_section(result)
        count = result.findings.size
        out = ["", @ui.section("Cached Feed Hits (#{count})")]

        if result.findings.empty?
          empty_icon = @theme.paint(@theme.glyph(:empty), :muted)
          out << "    #{empty_icon} #{@theme.paint('No hits in local cache for this IP', :muted)}"
          return out
        end

        rows = result.findings.map do |f|
          cat_style = CATEGORY_STYLES.fetch(f.category.to_s, :white)
          weight_style = f.contribution >= 30 ? :bold_red : (f.contribution >= 20 ? :yellow : :cyan)
          [
            @theme.paint(f.feed_key, :bold_white),
            @theme.paint(f.category, cat_style),
            @theme.paint("+#{f.contribution}", weight_style),
            @theme.paint(f.raw_score ? f.raw_score.to_s : "-", :muted),
            f.note || @theme.paint("-", :muted)
          ]
        end

        out << ""
        out.concat(@ui.table(
                     %w[FEED CATEGORY WEIGHT RAW NOTE],
                     rows,
                     align: %i[left left right right left],
                     indent: 4
                   ))
        out
      end

      def geo_section(result)
        geo = result.geo
        return [] unless geo

        rows = [
          ["country", geo.country],
          ["city", geo.city],
          ["network", geo.network],
          ["asn", geo.asn && "#{geo.asn} #{geo.asn_organization}".strip],
          ["ptr", geo.ptr],
          ["rdap handle", geo.rdap_handle],
          ["rdap created", geo.rdap_created],
          ["sources", geo.sources.uniq.join(", ")]
        ].reject { |_, v| v.nil? || v.to_s.empty? }
        return [] if rows.empty?

        out = ["", @ui.section("Enrichment")]
        out.concat(@ui.kv(rows, indent: 4, label_width: 12))
        out
      end

      def warnings_section(result)
        return [] if result.warnings.empty?

        ["", *@ui.callout(result.warnings, title: "Notes", style: :warn, indent: 2)]
      end

      def kv_line(label, value)
        "#{@theme.paint(@ui.pad_right(label, 8), :muted)} #{@theme.paint(':', :muted)} #{value}"
      end

      def border_color_for(level)
        case level
        when :malicious  then :red
        when :suspicious then :yellow
        when :low        then :cyan
        when :clean      then :green
        else                  :muted
        end
      end

      def address_description(result)
        family = result.indicator.ipv6? ? "IPv6" : "IPv4"
        result.private? ? "Private #{family}" : "Public #{family}"
      end

      def format_short_geo(geo)
        return @theme.paint("-", :muted) unless geo

        parts = [geo.country, geo.asn_organization || geo.asn].compact.reject(&:empty?)
        sep = @theme.unicode? ? " · " : " / "
        parts.empty? ? @theme.paint("-", :muted) : @theme.paint(parts.join(sep), :muted)
      end

      def verdict_counts(results)
        order = %i[malicious suspicious low clean unknown]
        grouped = results.group_by { |r| r.verdict.to_sym }
        parts = order.filter_map do |level|
          count = grouped[level]&.size.to_i
          next if count.zero?

          style = @theme.verdict_style(level)
          @theme.paint("#{count} #{level}", style[:text])
        end
        sep = @theme.paint(@theme.unicode? ? "  •  " : "  |  ", :muted)
        "#{@theme.paint('Totals:', :muted)} #{parts.join(sep)}"
      end
    end
  end
end
