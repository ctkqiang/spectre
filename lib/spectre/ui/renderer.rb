# frozen_string_literal: true

module Spectre
  module UI
    # High-level layout primitives for modern, readable terminal output.
    #
    # Visual language is the red-team console: a block-letter SPECTRE banner on
    # real terminals, blood-red section chrome, and an ops capability strip.
    class Renderer
      # Slim 4x5 block-letter font used by the red-team banner.
      BANNER_FONT = {
        "S" => ["▄▄▄▄", "█   ", "▄▄▄▄", "   █", "▄▄▄▄"],
        "P" => ["▄▄▄▄", "█  █", "▄▄▄▄", "█   ", "█   "],
        "E" => ["▄▄▄▄", "█   ", "▄▄▄▄", "█   ", "▄▄▄▄"],
        "C" => ["▄▄▄▄", "█   ", "█   ", "█   ", "▄▄▄▄"],
        "T" => ["▄▄▄▄", " ▄█ ", " ▄█ ", " ▄█ ", " ▄█ "],
        "R" => ["▄▄▄▄", "█  █", "▄▄▄▄", "█ ▄ ", "█  █"],
        "O" => ["▄▄▄▄", "█  █", "█  █", "█  █", "▄▄▄▄"],
        "N" => ["█  █", "██ █", "█ ██", "█  █", "█  █"],
        "D" => ["▄▄▄ ", "█  █", "█  █", "█  █", "▄▄▄ "]
      }.freeze

      # Top-to-bottom ink gradient for the banner rows.
      BANNER_INK = %i[bold_red bold_red red red blood].freeze

      attr_reader :theme

      def initialize(theme: Theme.new)
        @theme = theme
      end

      def t = @theme

      def brand_header(title: "SPECTRE", subtitle: "offline-first incident response OSINT triage")
        g = ->(k) { t.glyph(k) }
        badge = t.paint("#{g.call(:skull)} #{title}", :bold_white, :brand)
        ver = t.paint("v#{Spectre::VERSION}", :muted)
        ops = t.paint(" RED TEAM OPS ", :ops)
        sub = t.paint(subtitle, :muted)
        strip = [
          t.paint("[0 API KEYS]", :bold_red),
          t.paint("[NO TELEMETRY]", :bold_red),
          t.paint("[NO SOCKETS UNLESS --live]", :bold_red)
        ].join(" ")
        rule = t.paint(g.call(:h) * (t.width - 2), :muted)

        out = banner(title) || []
        out << "  #{badge}  #{ver}  #{ops}".rstrip
        out << "  #{sub}"
        out << "  #{strip}"
        out << "  #{rule}"
        out.join("\n")
      end

      # Block-letter wordmark — real terminals only (never in pipes or tests),
      # so redirected output stays parseable. Words the font cannot draw in
      # full render no banner at all rather than a partial one.
      def banner(word = "SPECTRE")
        return nil unless t.tty? && t.width >= 60

        chars = word.to_s.upcase.each_char.to_a
        return nil if chars.empty?

        glyphs = chars.map { |ch| BANNER_FONT[ch] }
        return nil if glyphs.any?(&:nil?)

        Array.new(5) do |row|
          art = glyphs.map { |glyph| glyph[row] }.join(" ").rstrip
          "  #{t.paint(art, BANNER_INK[row])}"
        end
      end

      def section(title, indent: 2)
        pad = " " * indent
        bullet = t.paint(t.glyph(:bullet), :accent)
        label = t.paint(title, :bold_red)
        used = indent + 2 + t.visible_length(title) + 1
        rem = [t.width - used, 6].max
        line = t.paint(t.glyph(:h) * rem, :muted)
        "#{pad}#{bullet} #{label} #{line}"
      end

      # Draws a rounded card with ANSI-aware padding.
      def panel(lines, title: nil, right_title: nil, border_style: :muted, width: nil, indent: 2)
        pad = " " * indent
        box_w = (width || (t.width - indent)).clamp(40, 110)
        inner_w = box_w - 4 # "│ " + content + " │"

        tl = t.paint(t.glyph(:tl), border_style)
        tr = t.paint(t.glyph(:tr), border_style)
        bl = t.paint(t.glyph(:bl), border_style)
        br = t.paint(t.glyph(:br), border_style)
        v  = t.paint(t.glyph(:v), border_style)

        top = build_top_border(box_w, tl, tr, title: title, right_title: right_title, border_style: border_style)
        bottom = "#{bl}#{t.paint(t.glyph(:h) * (box_w - 2), border_style)}#{br}"

        body = Array(lines).map do |line|
          if line == :divider
            ml = t.paint(t.glyph(:ml), border_style)
            mr = t.paint(t.glyph(:mr), border_style)
            "#{pad}#{ml}#{t.paint(t.glyph(:h) * (box_w - 2), border_style)}#{mr}"
          else
            "#{pad}#{v} #{fit_line(line.to_s, inner_w)} #{v}"
          end
        end

        (["#{pad}#{top}"] + body + ["#{pad}#{bottom}"]).join("\n")
      end

      def verdict_badge(verdict)
        level = verdict.to_sym
        style = t.verdict_style(level)
        icon = t.glyph(style[:icon])
        label = t.color? ? " #{icon} #{level.to_s.upcase} " : "#{icon} #{level.to_s.upcase}"
        t.paint(label, style[:pill])
      end

      def mode_badge(mode)
        if mode.to_sym == :live
          t.paint("#{t.glyph(:live)} LIVE", :pill_live)
        else
          t.paint("#{t.glyph(:info)} OFFLINE", :pill_offline)
        end
      end

      def status_badge(label, kind)
        case kind
        when :ok    then t.paint("#{t.glyph(:ok)} #{label}", :pill_ok)
        when :error then t.paint("#{t.glyph(:err)} #{label}", :pill_error)
        when :warn  then t.paint("#{t.glyph(:warn)} #{label}", :pill_warn)
        when :info  then t.paint("#{t.glyph(:info)} #{label}", :accent)
        else             t.paint("#{t.glyph(:empty)} #{label}", :pill_muted)
        end
      end

      def score_bar(score, max: 100, width: 22, level: :unknown)
        clamped = score.to_i.clamp(0, max)
        filled = ((clamped.to_f / max) * width).round
        empty = width - filled
        style = t.verdict_style(level)

        bar = t.paint(t.glyph(:bar_full) * filled, style[:bar]) +
              t.paint(t.glyph(:bar_empty) * empty, :muted)
        num = t.paint("#{clamped}/#{max}", style[:text])
        "#{bar}  #{num}"
      end

      def kv(pairs, indent: 2, label_width: nil, separator: " : ")
        visible_pairs = pairs.reject { |_, v| v.nil? || v.to_s.empty? }
        return [] if visible_pairs.empty?

        lw = label_width || visible_pairs.map { |k, _| t.visible_length(k) }.max
        pad = " " * indent
        visible_pairs.map do |k, v|
          key_str = pad_right(k.to_s, lw)
          "#{pad}#{t.paint(key_str, :muted)}#{t.paint(separator, :muted)}#{v}"
        end
      end

      def table(headers, rows, align: [], indent: 2, gap: 2)
        return [] if headers.empty?

        widths = headers.each_with_index.map do |h, idx|
          col_cells = [h] + rows.map { |r| r[idx].to_s }
          col_cells.map { |c| t.visible_length(c) }.max
        end

        pad = " " * indent
        sep_space = " " * gap

        last_idx = headers.size - 1
        header_line = headers.each_with_index.map do |h, idx|
          cell = idx == last_idx && (align[idx] || :left) == :left ? h.to_s : align_cell(h.to_s, widths[idx], align[idx] || :left)
          t.paint(cell, :bold, :muted)
        end.join(sep_space)

        rule_width = [widths.sum + (gap * last_idx), t.width - indent].min
        rule_line = t.glyph(:h) * rule_width

        body_lines = rows.map do |row|
          cells = headers.each_index.map do |idx|
            if idx == last_idx && (align[idx] || :left) == :left
              row[idx].to_s
            else
              align_cell(row[idx].to_s, widths[idx], align[idx] || :left)
            end
          end
          "#{pad}#{cells.join(sep_space)}"
        end

        [
          "#{pad}#{header_line}",
          "#{pad}#{t.paint(rule_line, :muted)}",
          *body_lines
        ]
      end

      def callout(messages, title: nil, style: :warn, indent: 2)
        items = Array(messages).reject { |m| m.nil? || m.to_s.empty? }
        return [] if items.empty?

        color = case style
                when :error then :red
                when :ok    then :green
                when :info  then :cyan
                else             :yellow
                end
        icon = case style
               when :error then t.glyph(:err)
               when :ok    then t.glyph(:ok)
               when :info  then t.glyph(:info)
               else             t.glyph(:warn)
               end

        pad = " " * indent
        bar = t.paint(t.glyph(:v), color)
        out = []
        out << "#{pad}#{bar} #{t.paint("#{icon} #{title}", :bold, color)}" if title
        items.each do |msg|
          prefix = title ? "  " : "#{t.paint(icon, color)} "
          out << "#{pad}#{bar} #{prefix}#{msg}"
        end
        out
      end

      def hint(message, indent: 2)
        pad = " " * indent
        "#{pad}#{t.paint("#{t.glyph(:bullet)} Tip:", :accent)} #{t.paint(message, :muted)}"
      end

      def format_number(num)
        num.to_i.to_s.reverse.gsub(/(\d{3})(?=\d)/, '\\1,').reverse
      end

      def format_bytes(bytes)
        b = bytes.to_f
        return "#{b.to_i} B" if b < 1024
        return format("%.1f KiB", b / 1024.0) if b < 1024 * 1024

        format("%.1f MiB", b / (1024.0 * 1024.0))
      end

      def pad_right(str, width)
        vis = t.visible_length(str)
        vis >= width ? str.to_s : "#{str}#{' ' * (width - vis)}"
      end

      def pad_left(str, width)
        vis = t.visible_length(str)
        vis >= width ? str.to_s : "#{' ' * (width - vis)}#{str}"
      end

      def fit_line(str, width)
        vis = t.visible_length(str)
        return pad_right(str, width) if vis <= width

        # Truncate safely only when plain text exceeds width
        plain = t.strip_ansi(str)
        return str if plain.length <= width

        ellipsis = t.unicode? ? "…" : "."
        "#{plain[0, [width - ellipsis.length, 1].max]}#{ellipsis}"
      end

      def wrap(text, width: nil, indent: 2)
        w = (width || (t.width - indent - 2)).clamp(30, 96)
        pad = " " * indent
        text.to_s.gsub(/\s+/, " ").strip.scan(/.{1,#{w}}(?:\s|$)/).map { |l| "#{pad}#{l.strip}" }
      end

      private

      def align_cell(str, width, alignment)
        alignment == :right ? pad_left(str, width) : pad_right(str, width)
      end

      def build_top_border(box_w, tl, tr, title:, right_title:, border_style:)
        inner = box_w - 2
        left_part = title ? "#{t.paint(t.glyph(:h), border_style)} #{title} " : ""
        right_part = right_title ? " #{right_title} #{t.paint(t.glyph(:h), border_style)}" : ""
        used = t.visible_length(left_part) + t.visible_length(right_part)
        fill = [inner - used, 1].max
        "#{tl}#{left_part}#{t.paint(t.glyph(:h) * fill, border_style)}#{right_part}#{tr}"
      end
    end
  end
end
