# frozen_string_literal: true

require "ipaddr"

module Spectre
  module Sources
    # IPsum — aggregated multi-blacklist score. Format: "1.2.3.4<TAB>7".
    # The hit count is stored as raw_score and folded into the triage score.
    class IPsum < Base
      source key: "ipsum",
             name: "IPsum Aggregated Feeds",
             url: "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",
             kind: :ip,
             category: :aggregated,
             weight: 20,
             group: "Multi-Type Aggregators",
             format: :txt,
             ioc_types: %i[ip],
             frequency: "Daily"

      def parse(body)
        body.each_line.filter_map do |line|
          line = line.strip
          next if line.empty? || line.start_with?("#", ";")

          value, count = line.split(/\s+/, 2)
          next unless valid_ip?(value)

          entry(value, score: count.to_i, note: "#{count.to_i} blacklists")
        end
      end

      private

      def valid_ip?(value)
        IPAddr.new(value).ipv4?
      rescue IPAddr::InvalidAddressError
        false
      end
    end

    # FireHOL level 1 — curated "do not route" set (IPs and CIDRs).
    class FireholLevel1 < Base
      source key: "firehol_level1",
             name: "FireHOL Level 1",
             url: "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
             kind: :cidr,
             category: :hostile,
             weight: 15,
             group: "Scanner & Edge Blocklists",
             format: :txt,
             ioc_types: %i[cidr],
             frequency: "Daily"

      def parse(body)
        body.each_line.filter_map do |line|
          line = line.strip
          next if line.empty? || line.start_with?("#", ";")

          value = line.split(/\s+/).first
          next unless cidr?(value)

          entry(value, note: "firehol l1")
        end
      end

      private

      def cidr?(value)
        IPAddr.new(value)
        true
      rescue IPAddr::InvalidAddressError
        false
      end
    end
  end
end
