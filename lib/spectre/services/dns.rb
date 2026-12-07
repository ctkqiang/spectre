# frozen_string_literal: true

require "resolv"
require "json"

module Spectre
  module Services
    # Reverse DNS (PTR) lookups. Failures are soft: they raise EnrichmentError
    # which the triage engine turns into a warning.
    class PtrResolver
      def initialize(resolver: nil)
        @resolver = resolver
      end

      # @return [String, nil]
      def resolve(ip)
        names = (@resolver || default_resolver).getnames(ip)
        name = names.nil? || names.empty? ? nil : names.first
        name && name.to_s
      rescue Resolv::ResolvError, Resolv::ResolvTimeout, IOError, SystemCallError => e
        raise Spectre::EnrichmentError, "PTR lookup for #{ip} failed: #{e.message}"
      end

      private

      def default_resolver
        Resolv::DNS.new.tap { |d| d.timeouts = [2, 2] }
      end
    end

    # Team Cymru "origin ASN" DNS service: reversed IP queried against
    # origin.asn.cymru.com returns "ASN | prefix | CC | registry | allocated".
    # This is the classic keyless ASN lookup used by IR tooling.
    class AsnResolver
      SUFFIX = "origin.asn.cymru.com".freeze
      TXT_SUFFIX = "origin6.asn.cymru.com".freeze

      def initialize(resolver: nil)
        @resolver = resolver
      end

      # @return [Hash] :asn, :prefix, :cc, :as_name
      def resolve(ip)
        target = Models::Indicator.parse(ip)
        query = reverse_query(target)
        txt = lookup(query)
        raise EnrichmentError, "no Team Cymru answer for #{ip}" if txt.nil?

        asn, prefix, cc, _registry, _allocated = txt.split("|").map(&:strip)
        raise EnrichmentError, "malformed Team Cymru answer for #{ip}: #{txt}" if asn.nil?

        { asn: asn.split.first.to_i, prefix: prefix, cc: cc, as_name: nil }
      rescue IPAddr::InvalidAddressError => e
        raise EnrichmentError, e.message
      end

      private

      def reverse_query(target)
        if target.ipv4?
          target.ip.to_s.split(".").reverse.join(".") + ".#{SUFFIX}"
        else
          nibbles = target.range_start_hex.chars.reverse.join(".")
          "#{nibbles}.#{TXT_SUFFIX}"
        end
      end

      def lookup(name)
        records = (@resolver || default_resolver).getresource(name, Resolv::DNS::Resource::IN::TXT)
        value = records.strings.join
        value.split("\n").first
      rescue Resolv::ResolvError, Resolv::ResolvTimeout, IOError, SystemCallError => e
        raise EnrichmentError, "Team Cymru lookup failed: #{e.message}"
      end

      def default_resolver
        Resolv::DNS.new.tap { |d| d.timeouts = [2, 2] }
      end
    end

    # RDAP: registry data (allocation org, country, created/updated, handle).
    # We use the public rdap.org bootstrap redirector — no API key required.
    class RdapClient
      BASE = "https://rdap.org/ip/".freeze

      def initialize(http: HttpClient.new, base: BASE)
        @http = http
        @base = base
      end

      # @return [Hash] parsed RDAP entity data
      def lookup(ip)
        response = @http.get("#{@base}#{ip}")
        data = JSON.parse(response.body)
        {
          handle: data["handle"],
          country: data["country"],
          network: data["endAddress"] ? "#{data['startAddress']}-#{data['endAddress']}" : data["startAddress"],
          created: data["events"]&.find { |e| e["eventAction"] == "registration" }&.dig("eventDate"),
          updated: data["events"]&.find { |e| e["eventAction"] == "last changed" }&.dig("eventDate"),
          name: data["name"],
          raw: data
        }
      rescue JSON::ParserError => e
        raise EnrichmentError, "invalid RDAP response for #{ip}: #{e.message}"
      end
    end
  end
end
