# frozen_string_literal: true

require "json"

module Spectre
  module Services
    # Parses Zeek (TSV & JSON: conn/dns/ssl/http) and Suricata (eve.json) logs
    # to extract unique external IPs, domains/SNI, JA3 fingerprints, and URI paths
    # with event occurrence counts for fast offline correlation.
    class LogParser
      Result = Struct.new(:format, :events_parsed, :counts, keyword_init: true)

      # @param content [String]
      # @param format [Symbol] :auto, :zeek, or :suricata
      # @return [Result]
      def parse(content, format: :auto)
        counts = Hash.new(0)
        events = 0
        detected = format.to_sym

        lines = content.to_s.each_line.map(&:chomp)
        if detected == :auto
          detected = detect_format(lines)
        end

        case detected
        when :zeek_tsv
          events = parse_zeek_tsv(lines, counts)
        when :zeek, :zeek_json
          events = parse_zeek_json(lines, counts)
        when :suricata
          events = parse_suricata_eve(lines, counts)
        else
          # Fallback: try JSON lines then Zeek TSV
          events = if lines.any? { |l| l.start_with?("#fields") }
                     detected = :zeek_tsv
                     parse_zeek_tsv(lines, counts)
                   else
                     detected = :suricata
                     parse_suricata_eve(lines, counts)
                   end
        end

        Result.new(format: detected, events_parsed: events, counts: counts)
      end

      private

      def detect_format(lines)
        return :zeek_tsv if lines.any? { |l| l.start_with?("#fields") || l.start_with?("#separator") }

        first_json = lines.find { |l| l.strip.start_with?("{") }
        if first_json
          obj = JSON.parse(first_json) rescue nil
          if obj.is_a?(Hash)
            return :suricata if obj.key?("event_type") || obj.key?("src_ip") || obj.key?("dest_ip")
            return :zeek_json if obj.key?("id.orig_h") || obj.key?("id.resp_h") || obj.key?("uid")
          end
        end

        :suricata
      end

      def parse_zeek_tsv(lines, counts)
        sep = "\t"
        fields = nil
        events = 0

        lines.each do |line|
          next if line.empty?

          if line.start_with?("#separator ")
            raw_sep = line.sub("#separator ", "").strip
            sep = raw_sep == '\x09' ? "\t" : raw_sep
            next
          elsif line.start_with?("#fields")
            fields = line.split(sep)[1..]
            next
          elsif line.start_with?("#")
            next
          end

          next unless fields

          cols = line.split(sep, -1)
          row = {}
          fields.each_with_index { |f, idx| row[f] = cols[idx] }
          events += 1
          collect_zeek_row(row, counts)
        end
        events
      end

      def parse_zeek_json(lines, counts)
        events = 0
        lines.each do |line|
          s = line.strip
          next unless s.start_with?("{")

          row = JSON.parse(s)
          next unless row.is_a?(Hash)

          events += 1
          collect_zeek_row(row, counts)
        rescue JSON::ParserError
          next
        end
        events
      end

      def collect_zeek_row(row, counts)
        %w[id.orig_h id.resp_h tx_hosts rx_hosts].each do |k|
          val = row[k]
          Array(val).each { |ip| record_ip(ip, counts) }
        end

        %w[query server_name host].each do |k|
          val = clean_zeek(row[k])
          record_domain(val, counts) if val
        end

        %w[ja3 ja3s].each do |k|
          val = clean_zeek(row[k])
          counts[[:ja3, val.downcase]] += 1 if val && val.match?(/\A[0-9a-f]{32}\z/i)
        end

        uri = clean_zeek(row["uri"])
        if uri && uri.start_with?("/") && uri.length > 1
          path = uri.split("?", 2).first
          counts[[:uri_path, path]] += 1 if path && path.length > 1
        end
      end

      def parse_suricata_eve(lines, counts)
        events = 0
        lines.each do |line|
          s = line.strip
          next unless s.start_with?("{")

          ev = JSON.parse(s)
          next unless ev.is_a?(Hash)

          events += 1
          record_ip(ev["src_ip"], counts)
          record_ip(ev["dest_ip"], counts)

          if (dns = ev["dns"]).is_a?(Hash)
            record_domain(dns["rrname"], counts)
          end

          if (tls = ev["tls"]).is_a?(Hash)
            record_domain(tls["sni"], counts)
            ja3 = tls.dig("ja3", "hash")
            counts[[:ja3, ja3.downcase]] += 1 if ja3.is_a?(String) && ja3.match?(/\A[0-9a-f]{32}\z/i)
            ja3s = tls.dig("ja3s", "hash")
            counts[[:ja3, ja3s.downcase]] += 1 if ja3s.is_a?(String) && ja3s.match?(/\A[0-9a-f]{32}\z/i)
          end

          if (http = ev["http"]).is_a?(Hash)
            record_domain(http["hostname"], counts)
            url = http["url"].to_s
            if url.start_with?("/") && url.length > 1
              path = url.split("?", 2).first
              counts[[:uri_path, path]] += 1 if path && path.length > 1
            end
          end
        rescue JSON::ParserError
          next
        end
        events
      end

      def clean_zeek(val)
        return nil if val.nil?

        s = val.to_s.strip
        return nil if s.empty? || s == "-" || s == "(empty)"

        s
      end

      def record_ip(raw, counts)
        s = clean_zeek(raw)
        return unless s

        ind = Models::Indicator.parse(s)
        return if ind.cidr? || ind.private?

        counts[[:ip, ind.to_s]] += 1
      rescue InvalidIndicator
        nil
      end

      def record_domain(raw, counts)
        s = clean_zeek(raw)
        return unless s

        host = s.downcase.chomp(".")
        return unless host.match?(Models::Ioc::HOSTNAME_RE)

        counts[[:domain, host]] += 1
      end
    end
  end
end
