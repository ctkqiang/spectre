# frozen_string_literal: true

require "csv"
require "json"

module Spectre
  module Sources
    # Dynamic source adapter for user-registered custom/private feeds
    # (supports remote URLs or local files in TXT, CSV, JSON, STIX, or MISP formats).
    class CustomSource
      attr_reader :key, :name, :url, :location, :kind, :category, :weight, :format, :ioc_type

      def initialize(row)
        @key      = row["source_key"]
        @name     = row["name"]
        @location = row["location"]
        @url      = row["location"]
        @format   = (row["format"] || "txt").to_sym
        @ioc_type = (row["ioc_type"] || "auto").to_sym
        @kind     = @ioc_type == :ip ? :ip : :mixed
        @category = (row["category"] || "hostile").to_sym
        @weight   = (row["weight"] || 30).to_i
      end

      def local_file?
        !@location.start_with?("http://", "https://")
      end

      def ip_capable?  = %i[ip cidr auto mixed].include?(@ioc_type)
      def ioc_capable? = !%i[ip cidr].include?(@ioc_type)

      def parse(body)
        case @format
        when :csv        then parse_csv(body)
        when :json       then parse_json(body)
        when :stix       then parse_stix(body)
        when :misp       then parse_misp(body)
        else                  parse_txt(body)
        end
      end

      private

      def parse_txt(body)
        body.to_s.each_line.filter_map do |line|
          cleaned = line.sub(/#.*/, "").strip
          next if cleaned.empty?

          val, note = cleaned.split(/\s+/, 2)
          build_entry(val, note: note || "custom feed: #{@key}")
        end
      end

      def parse_csv(body)
        out = []
        CSV.parse(body.to_s) do |row|
          next if row.nil? || row.empty?

          first = row[0].to_s.strip
          next if first.empty? || first.start_with?("#")
          next if %w[indicator value ioc ip domain url hash].include?(first.downcase)

          note = row[1..].compact.map(&:strip).reject(&:empty?).join(" · ")
          e = build_entry(first, note: note.empty? ? "custom feed: #{@key}" : note)
          out << e if e
        end
        out
      rescue CSV::MalformedCSVError
        parse_txt(body)
      end

      def parse_json(body)
        data = JSON.parse(body.to_s)
        items = data.is_a?(Hash) ? (data["indicators"] || data["iocs"] || data["items"] || data["entries"] || []) : Array(data)
        items.filter_map do |item|
          if item.is_a?(String)
            build_entry(item, note: "custom feed: #{@key}")
          elsif item.is_a?(Hash)
            val = item["value"] || item["indicator"] || item["ip"] || item["domain"] || item["url"] || item["hash"]
            next unless val

            note = item["note"] || item["description"] || item["tag"] || "custom feed: #{@key}"
            hint = item["type"] ? item["type"].to_sym : nil
            build_entry(val, note: note.to_s, hint: hint)
          end
        end
      rescue JSON::ParserError
        []
      end

      def parse_stix(body)
        data = JSON.parse(body.to_s)
        objects = data.is_a?(Hash) ? Array(data["objects"]) : Array(data)
        objects.filter_map do |obj|
          next unless obj.is_a?(Hash) && obj["type"] == "indicator"

          pattern = obj["pattern"].to_s
          m = pattern.match(/'([^']+)'/)
          next unless m

          build_entry(m[1], note: obj["name"] || obj["description"] || "stix indicator")
        end
      rescue JSON::ParserError
        []
      end

      def parse_misp(body)
        data = JSON.parse(body.to_s)
        attrs = data.dig("Event", "Attribute") || data["Attribute"] || []
        Array(attrs).filter_map do |attr|
          next unless attr.is_a?(Hash)

          val = attr["value"].to_s.strip
          next if val.empty?

          val = val.split("|").first if val.include?("|")
          build_entry(val, note: attr["comment"].to_s.empty? ? "misp: #{attr['type']}" : attr["comment"])
        end
      rescue JSON::ParserError
        []
      end

      def build_entry(raw, note:, hint: nil)
        effective_hint = hint || (@ioc_type == :auto ? nil : @ioc_type)
        ioc = Models::Ioc.parse(raw, hint: effective_hint)
        Entry.new(value: ioc.value, type: ioc.type, note: note)
      rescue InvalidIndicator
        nil
      end
    end
  end
end
