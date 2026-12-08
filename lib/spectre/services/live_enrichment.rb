# frozen_string_literal: true

require "digest"
require "json"
require "openssl"
require "resolv"
require "socket"
require "timeout"

module Spectre
  module Services
    # Keyless DNS record enumeration (A, AAAA, MX, TXT, NS, CNAME) for --live domain/URL triage.
    class DnsRecordClient
      RECORD_TYPES = {
        "A"     => Resolv::DNS::Resource::IN::A,
        "AAAA"  => Resolv::DNS::Resource::IN::AAAA,
        "MX"    => Resolv::DNS::Resource::IN::MX,
        "TXT"   => Resolv::DNS::Resource::IN::TXT,
        "NS"    => Resolv::DNS::Resource::IN::NS,
        "CNAME" => Resolv::DNS::Resource::IN::CNAME
      }.freeze

      def initialize(resolver: nil)
        @resolver = resolver
      end

      # @param host [String]
      # @return [Hash{String => Array<String>}]
      def lookup(host)
        dns = @resolver || default_resolver
        result = {}

        RECORD_TYPES.each do |label, klass|
          resources = dns.getresources(host, klass)
          values = Array(resources).filter_map { |r| format_resource(label, r) }.uniq
          result[label] = values unless values.empty?
        rescue Resolv::ResolvError, Resolv::ResolvTimeout, IOError, SystemCallError
          next
        end

        result
      end

      private

      def format_resource(label, r)
        case label
        when "A", "AAAA" then r.address.to_s
        when "MX"        then "#{r.preference} #{r.exchange}"
        when "TXT"       then r.strings.join
        when "NS", "CNAME" then r.name.to_s
        else r.to_s
        end
      end

      def default_resolver
        Resolv::DNS.new.tap { |d| d.timeouts = [2, 2] }
      end
    end

    # Keyless Domain RDAP lookup via rdap.org bootstrap.
    class DomainRdapClient
      BASE = "https://rdap.org/domain/".freeze

      def initialize(http: HttpClient.new, base: BASE)
        @http = http
        @base = base
      end

      # @param domain [String]
      # @return [Hash]
      def lookup(domain)
        response = @http.get("#{@base}#{domain}")
        data = JSON.parse(response.body)

        events = Array(data["events"])
        registrar = extract_registrar(Array(data["entities"]))
        nameservers = Array(data["nameservers"]).filter_map { |ns| ns["ldhName"] }.uniq

        {
          "domain"      => data["ldhName"] || domain,
          "registrar"   => registrar,
          "status"      => Array(data["status"]),
          "created"     => events.find { |e| e["eventAction"] == "registration" }&.dig("eventDate"),
          "expires"     => events.find { |e| e["eventAction"] == "expiration" }&.dig("eventDate"),
          "updated"     => events.find { |e| e["eventAction"] == "last changed" }&.dig("eventDate"),
          "nameservers" => nameservers
        }.compact
      rescue JSON::ParserError => e
        raise EnrichmentError, "invalid domain RDAP response for #{domain}: #{e.message}"
      end

      private

      def extract_registrar(entities)
        reg = entities.find { |e| Array(e["roles"]).include?("registrar") }
        return nil unless reg

        vcard = reg["vcardArray"]
        if vcard.is_a?(Array) && vcard[1].is_a?(Array)
          fn = vcard[1].find { |entry| entry.is_a?(Array) && entry[0] == "fn" }
          return fn[3].to_s if fn && fn[3]
        end
        reg["handle"]
      end
    end

    # Keyless TLS certificate inspector (connects only on --live).
    class TlsInspector
      def initialize(timeout: 5, connector: nil)
        @timeout = timeout
        @connector = connector
      end

      # @param host [String]
      # @param port [Integer]
      # @return [Hash]
      def inspect_host(host, port: 443)
        cert = if @connector
                 @connector.call(host, port)
               else
                 fetch_cert(host, port)
               end
        return nil unless cert

        parse_cert(cert)
      rescue StandardError => e
        raise EnrichmentError, "TLS inspection for #{host}:#{port} failed: #{e.message}"
      end

      def parse_cert(cert)
        sans = extract_sans(cert)
        {
          "subject"    => cert.subject.to_s,
          "issuer"     => cert.issuer.to_s,
          "serial"     => cert.serial.to_s(16),
          "not_before" => cert.not_before&.utc&.strftime("%Y-%m-%dT%H:%M:%SZ"),
          "not_after"  => cert.not_after&.utc&.strftime("%Y-%m-%dT%H:%M:%SZ"),
          "sha256"     => Digest::SHA256.hexdigest(cert.to_der),
          "sans"       => sans
        }.compact
      end

      private

      def fetch_cert(host, port)
        Timeout.timeout(@timeout) do
          tcp = TCPSocket.new(host, port)
          ctx = OpenSSL::SSL::SSLContext.new
          ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE
          ssl = OpenSSL::SSL::SSLSocket.new(tcp, ctx)
          ssl.hostname = host
          ssl.sync_close = true
          ssl.connect
          cert = ssl.peer_cert
          ssl.close
          cert
        end
      end

      def extract_sans(cert)
        ext = cert.extensions.find { |e| e.oid == "subjectAltName" }
        return [] unless ext

        ext.value.split(",").map { |part| part.strip.sub(/\A(?:DNS|IP Address):/i, "") }.reject(&:empty?)
      end
    end

    # Keyless BGP/RPKI origin validation via RIPE Stat public API (only on --live).
    class BgpRpkiClient
      BASE = "https://stat.ripe.net/data/rpki-validation/data.json".freeze

      def initialize(http: HttpClient.new, base: BASE)
        @http = http
        @base = base
      end

      def lookup(asn:, prefix:)
        num = asn.to_s.sub(/\AAS/i, "")
        url = "#{@base}?resource=#{num}&prefix=#{prefix}"
        response = @http.get(url)
        data = JSON.parse(response.body)
        status = data.dig("data", "status")
        return nil unless status

        {
          "asn"    => num.to_i,
          "prefix" => prefix,
          "state"  => status.to_s
        }
      rescue JSON::ParserError => e
        raise EnrichmentError, "invalid RPKI response: #{e.message}"
      end
    end
  end
end
