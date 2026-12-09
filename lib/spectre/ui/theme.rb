# frozen_string_literal: true

require "io/console"

module Spectre
  module UI
    # Terminal capability detection, ANSI color palette, and Unicode/ASCII glyphs.
    #
    # House style is the red-team console: black-on-red ops branding, blood-red
    # accents for bullets/prompts/section rules. Verdict and status colors stay
    # semantic (malicious=red, suspicious=yellow, clean=green) so a verdict is
    # never mistaken for chrome.
    class Theme
      RESET = "\e[0m"

      STYLES = {
        bold: "\e[1m",
        dim: "\e[2m",
        italic: "\e[3m",
        underline: "\e[4m",
        red: "\e[91m",
        green: "\e[92m",
        yellow: "\e[93m",
        blue: "\e[94m",
        magenta: "\e[95m",
        cyan: "\e[96m",
        white: "\e[97m",
        muted: "\e[90m",
        # Red-team console chrome.
        brand: "\e[1;91m",
        accent: "\e[91m",
        hacker: "\e[1;31m",
        blood: "\e[31m",
        ops: "\e[1;97;41m",
        bold_red: "\e[1;91m",
        bold_green: "\e[1;92m",
        bold_yellow: "\e[1;93m",
        bold_cyan: "\e[1;96m",
        bold_magenta: "\e[1;95m",
        bold_white: "\e[1;97m",
        pill_malicious: "\e[1;97;41m",
        pill_suspicious: "\e[1;30;43m",
        pill_low: "\e[1;30;46m",
        pill_clean: "\e[1;30;42m",
        pill_unknown: "\e[1;97;100m",
        pill_offline: "\e[1;31m",
        pill_live: "\e[1;97;41m",
        pill_ok: "\e[1;92m",
        pill_error: "\e[1;91m",
        pill_warn: "\e[1;93m",
        pill_muted: "\e[90m"
      }.freeze

      UNICODE_GLYPHS = {
        tl: "╭", tr: "╮", bl: "╰", br: "╯",
        h: "─", v: "│", ml: "├", mr: "┤",
        ok: "✔", err: "✖", warn: "▲", info: "●",
        empty: "○", bullet: "▸", eq: "=", live: "◆",
        bar_full: "█", bar_empty: "░", rule: "─",
        # Red-team ops glyphs.
        skull: "☠", flag: "⚑", chevron: "❯"
      }.freeze

      ASCII_GLYPHS = {
        tl: "+", tr: "+", bl: "+", br: "+",
        h: "-", v: "|", ml: "+", mr: "+",
        ok: "+", err: "x", warn: "!", info: "*",
        empty: "o", bullet: ">", eq: "=", live: "*",
        bar_full: "#", bar_empty: "-", rule: "-",
        # Red-team ops glyphs (plain-ASCII fallback).
        skull: "x", flag: "|", chevron: ">"
      }.freeze

      VERDICT_STYLES = {
        malicious: { pill: :pill_malicious, text: :bold_red, bar: :red, icon: :err },
        suspicious: { pill: :pill_suspicious, text: :bold_yellow, bar: :yellow, icon: :warn },
        low: { pill: :pill_low, text: :bold_cyan, bar: :cyan, icon: :info },
        clean: { pill: :pill_clean, text: :bold_green, bar: :green, icon: :ok },
        unknown: { pill: :pill_unknown, text: :muted, bar: :muted, icon: :empty }
      }.freeze

      ANSI_RE = /\e\[[0-9;]*m/

      attr_reader :io

      def self.color_enabled?(io: $stdout, force: nil)
        return force unless force.nil?
        return false if ENV["NO_COLOR"] && !ENV["NO_COLOR"].empty?
        return false if ENV["CLICOLOR"] == "0"
        return true if ENV["FORCE_COLOR"] && !ENV["FORCE_COLOR"].empty? && ENV["FORCE_COLOR"] != "0"
        return true if ENV["CLICOLOR_FORCE"] && !ENV["CLICOLOR_FORCE"].empty? && ENV["CLICOLOR_FORCE"] != "0"

        io.respond_to?(:tty?) && io.tty?
      end

      def self.unicode_enabled?(io: $stdout)
        enc = io.respond_to?(:external_encoding) && io.external_encoding
        return true if enc == Encoding::UTF_8

        lang = ENV["LC_ALL"] || ENV["LC_CTYPE"] || ENV["LANG"] || ""
        return true if lang.match?(/utf-?8/i)

        Encoding.default_external == Encoding::UTF_8
      end

      def initialize(io: $stdout, color: nil, unicode: nil)
        @io = io
        @color = self.class.color_enabled?(io: io, force: color)
        @unicode = unicode.nil? ? self.class.unicode_enabled?(io: io) : unicode
      end

      def color? = @color
      def unicode? = @unicode
      def tty? = @io.respond_to?(:tty?) && @io.tty?

      def glyph(name)
        (@unicode ? UNICODE_GLYPHS : ASCII_GLYPHS).fetch(name)
      end

      def paint(text, *styles)
        str = text.to_s
        return str unless @color

        codes = styles.flatten.compact.map { |s| STYLES.fetch(s, "") }.join
        return str if codes.empty?

        "#{codes}#{str}#{RESET}"
      end

      def verdict_style(level)
        VERDICT_STYLES.fetch(level.to_sym, VERDICT_STYLES[:unknown])
      end

      def strip_ansi(str)
        str.to_s.gsub(ANSI_RE, "")
      end

      def visible_length(str)
        strip_ansi(str).length
      end

      def width(min: 68, max: 88, default: 78)
        cols = detected_columns
        return default unless cols && cols.positive?

        cols.clamp(min, max)
      end

      private

      def detected_columns
        if @io.respond_to?(:winsize) && tty?
          _, cols = @io.winsize
          return cols if cols && cols.positive?
        end
        env_cols = ENV["COLUMNS"].to_i
        env_cols.positive? ? env_cols : nil
      rescue StandardError
        nil
      end
    end
  end
end
