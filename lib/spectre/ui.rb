# frozen_string_literal: true

module Spectre
  # Static-TUI drawing kit shared by every human-facing command: rounded
  # panels, rule-titled sections, aligned tables, status glyphs and a
  # colour palette that switches itself off for pipes, dumb terminals and
  # NO_COLOR.
  #
  # Everything returns plain strings — no cursor movement, no alternate
  # screen — so output stays redirectable, pipeable and testable.
  module UI
    DEFAULT_WIDTH = 72
    MIN_WIDTH     = 44
    MAX_WIDTH     = 120

    # Status glyphs (single codepoint, width 1 on common terminals).
    OK    = "✓"
    FAIL  = "✗"
    SKIP  = "○"
    WARN  = "⚠"
    DOT   = "●"
    RING  = "○"
    BULLET = "▸"
    CHECK = "✔"
    ARROW = "→"

    ANSI = /\e\[[0-9;]*m/

    # Named SGR parameters; raw parameter strings pass through unchanged.
    # `brand` / `accent` / `blood` carry the red-team console chrome.
    PALETTE = {
      bold: "1", dim: "2",
      red: "31", green: "32", yellow: "33", blue: "34",
      magenta: "35", cyan: "36", white: "37",
      bright_black: "90", bright_red: "91", bright_green: "92",
      bright_yellow: "93", bright_blue: "94", bright_white: "97",
      brand: "1;91", accent: "91", blood: "31"
    }.freeze

    # Verdict pill: bold text on a coloured background.
    VERDICT_BADGE = {
      "malicious"  => "1;41;97",
      "suspicious" => "1;43;30",
      "low"        => "1;46;30",
      "clean"      => "1;42;30",
      "unknown"    => "1;100;97"
    }.freeze

    # Verdict ink for score bars and dots.
    VERDICT_INK = {
      "malicious"  => "31",
      "suspicious" => "33",
      "low"        => "36",
      "clean"      => "32",
      "unknown"    => "90"
    }.freeze

    # Bound to one IO: `p = UI.painter(io); p.call("hi", :green, :bold)`.
    class Painter
      def initialize(enabled)
        @enabled = !!enabled
      end

      def enabled?
        @enabled
      end

      # +codes+ are palette names, or raw SGR parameter strings.
      def call(text, *codes)
        return text.to_s if !@enabled || codes.empty?

        params = codes.map { |c| PALETTE.fetch(c, c) }.join(";")
        "\e[#{params}m#{text}\e[0m"
      end
    end

    class << self
      def enabled?(io = $stdout)
        return false if ENV.key?("NO_COLOR")
        return false if ENV["TERM"] == "dumb"

        io.respond_to?(:tty?) && io.tty?
      end

      def painter(io = $stdout)
        Painter.new(enabled?(io))
      end

      # Terminal width, clamped to something sane; falls back to 72.
      def width(io = $stdout)
        cols = nil
        cols = io.winsize[1] if io.respond_to?(:winsize)
        cols = nil unless cols.is_a?(Integer) && cols.positive?
        (cols || DEFAULT_WIDTH).clamp(MIN_WIDTH, MAX_WIDTH)
      rescue StandardError
        DEFAULT_WIDTH
      end

      # Length as the terminal sees it (ANSI sequences are zero width).
      def visible_length(text)
        text.to_s.gsub(ANSI, "").length
      end

      # Cut to +max+ visible characters, marking the cut with an ellipsis.
      # ANSI is dropped on truncated lines — they were overflowing anyway.
      def truncate(text, max)
        return text.to_s if visible_length(text) <= max
        return "" if max <= 0

        plain = text.to_s.gsub(ANSI, "")
        plain[0, max - 1] + "…"
      end

      # Rounded box; the optional +title+ is embedded in the top edge.
      # Content lines get a 2-space gutter on each side.
      def box(lines, title: nil, painter:, min_width: 44)
        content_w = lines.map { |l| visible_length(l) }.max || 0
        w = [content_w + 6, min_width].max
        region = w - 6

        out = [box_top(title, w, painter)]
        lines.each do |line|
          body = truncate(line, region)
          pad = region - visible_length(body)
          edge = painter.call("│", :bright_black)
          out << "#{edge}  #{body}#{' ' * pad}  #{edge}"
        end
        out << painter.call("╰#{'─' * (w - 2)}╯", :bright_black)
        out
      end

      # `── Title ─────…` section rule (title in red-team chrome).
      def rule(title = nil, width: DEFAULT_WIDTH, painter: nil)
        p = painter || Painter.new(false)
        return p.call("─" * width, :bright_black) if title.nil?

        head = "── #{title} "
        rest = width - visible_length(head)
        rest = 0 if rest.negative?
        p.call(head, :bright_red, :bold) + p.call("─" * rest, :bright_black)
      end

      # Dim, key-aligned rows: `key   value`.
      def kv(pairs, painter:, key_width: nil)
        keys = pairs.map { |k, _| k.to_s }
        kw = key_width || keys.map(&:length).max || 0
        pairs.map do |k, v|
          "#{painter.call(k.to_s.ljust(kw), :bright_black)}  #{v}"
        end
      end

      # Aligned table: dim header, hairline separator, left/right cells.
      # Cells may be pre-painted — padding uses visible width.
      def table(headers, rows, painter: nil, aligns: nil)
        p = painter || Painter.new(false)
        cols = headers.size
        aligns ||= Array.new(cols, :left)
        widths = Array.new(cols) do |i|
          ([visible_length(headers[i])] + rows.map { |r| visible_length(r[i]) }).max || 0
        end

        out = []
        head = cols.times.map { |i| cell(headers[i].to_s, widths[i], aligns[i]) }.join("  ")
        out << p.call(head.rstrip, :bright_black, :bold)
        out << p.call(widths.map { |w| "─" * w }.join("  "), :bright_black)
        rows.each do |row|
          out << cols.times.map { |i| cell(row[i].to_s, widths[i], aligns[i]) }
                       .join("  ").rstrip
        end
        out
      end

      # Coloured verdict pill: ` MALICIOUS `.
      def badge(text, verdict: nil, painter: nil)
        p = painter || Painter.new(false)
        p.call(" #{text} ", VERDICT_BADGE.fetch(verdict.to_s, VERDICT_BADGE["unknown"]))
      end

      # `████░░░░` score bar, inked in the verdict colour.
      def bar(score, painter: nil, verdict: nil, cells: 20)
        p = painter || Painter.new(false)
        filled = ((score.to_i.clamp(0, 100) / 100.0) * cells).round
        ink = VERDICT_INK.fetch(verdict.to_s, VERDICT_INK["unknown"])
        p.call("█" * filled, ink) + p.call("░" * (cells - filled), :bright_black)
      end

      private

      def cell(text, width, align)
        pad = [width - visible_length(text), 0].max
        align == :right ? (" " * pad) + text : text + (" " * pad)
      end

      def box_top(title, w, p)
        if title
          label = truncate("─ #{title} ", w - 4)
          rest = w - 2 - visible_length(label)
          rest = 0 if rest.negative?
          p.call("╭", :bright_black) +
            p.call(label, :bright_red, :bold) +
            p.call("─" * rest, :bright_black) +
            p.call("╮", :bright_black)
        else
          p.call("╭#{'─' * (w - 2)}╮", :bright_black)
        end
      end
    end
  end
end
