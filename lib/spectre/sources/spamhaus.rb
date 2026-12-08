# frozen_string_literal: true

require "ipaddr"

module Spectre
  module Sources
    # Spamhaus DROP / DROPv6 — routed netblocks hijacked by spammers.
    # Format: "1.10.16.0/20 ; SBL256894" (the reference is kept as the note).
    class SpamhausDrop < Base
      source key: "spamhaus_drop",
             name: "Spamhaus DROP",
             url: "https://www.spamhaus.org/drop/drop.txt",
             kind: :cidr,
             category: :hijack,
             weight: 30,
             group: "Scanner & Edge Blocklists",
             format: :txt,
             ioc_types: %i[cidr],
             frequency: "Daily"

      def parse(body)
        parse_cidr_lines(body)
      end

      protected

      def parse_cidr_lines(body)
        body.each_line.filter_map do |line|
          line = line.strip
          next if line.empty? || line.start_with?("#", ";")

          value, ref = line.split(";", 2).map(&:strip)
          next unless value&.match?(%r{\A[\d.:a-f]+(/\d{1,3})?\z})
          next unless cidr?(value)

          entry(value, note: ref)
        end
      end

      def cidr?(value)
        IPAddr.new(value)
        true
      rescue IPAddr::InvalidAddressError
        false
      end
    end

    # Spamhaus DROPv6 — IPv6 counterpart of the DROP list.
    class SpamhausDropV6 < SpamhausDrop
      source key: "spamhaus_dropv6",
             name: "Spamhaus DROPv6",
             url: "https://www.spamhaus.org/drop/dropv6.txt",
             kind: :cidr,
             category: :hijack,
             weight: 30,
             group: "Scanner & Edge Blocklists",
             format: :txt,
             ioc_types: %i[cidr],
             frequency: "Daily"
    end
  end
end
