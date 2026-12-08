# frozen_string_literal: true

require "ipaddr"
require "resolv"
require "uri"

module Spectre
  module Services
    # Converts a URL (or hostname) into one or more IP addresses.
    #
    # Handles:
    #   - Full URLs with any scheme (https://example.com/path, http://host:8080, ftp://...)
    #   - URLs containing IPv4 or IPv6 literals (https://1.2.3.4/x, http://[2001:db8::1]/)
    #     -> extracted completely offline without DNS queries
    #   - Scheme-less URLs / hostnames (example.com/login, sub.example.org)
    #   - Defanged IR URLs (hxxps://evil[.]example[.]com/payload)
    #
    # Uses an injectable DNS resolver so unit tests stay 100% offline.
    class UrlResolver
      SCHEME_RE = /\A[a-z][a-z0-9+\-.]*:\/\//i
      HOSTNAME_LABEL_RE = /\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/i
      TLD_LETTER_RE = /[a-z]/i

      def initialize(resolver: nil)
        @resolver = resolver
      end

      # Convenience class-level entry points.
      def self.url_to_ip(url, resolver: nil)
        new(resolver: resolver).url_to_ip(url)
      end

      def self.url_to_ips(url, resolver: nil)
        new(resolver: resolver).url_to_ips(url)
      end

      def self.extract_host(url)
        new.extract_host(url)
      end

      def self.url?(raw)
        new.url?(raw)
      end

      # Returns true when +raw+ looks like a URL or domain name (and is NOT
      # already a bare IP address or CIDR block).
      #
      # @param raw [String]
      # @return [Boolean]
      def url?(raw)
        cleaned = refang(raw)
        return false if cleaned.empty? || cleaned.match?(/\s/)
        return false if bare_ip_or_cidr?(cleaned)

        if cleaned.match?(SCHEME_RE)
          host = parse_host_from_uri(cleaned)
          return !host.nil? && !host.empty?
        end

        host = parse_host_from_uri("http://#{cleaned}")
        return false if host.nil? || host.empty?

        if valid_ip?(host)
          # Accept scheme-less IP literals only when formatted as a URL (port or path),
          # e.g. "1.2.3.4:8080/a" or "1.2.3.4/malware.exe" (CIDRs already returned false above).
          return cleaned != host
        end

        valid_domain_hostname?(host)
      end

      # Extracts and validates the host portion from a URL or hostname.
      #
      # @param raw [String]
      # @return [String] normalized host (IP string without brackets, or lowercase hostname)
      # @raise [Spectre::InvalidIndicator]
      def extract_host(raw)
        cleaned = refang(raw)
        raise InvalidIndicator, "empty URL or target: #{raw.inspect}" if cleaned.empty?
        raise InvalidIndicator, "invalid URL (contains whitespace): #{raw.inspect}" if cleaned.match?(/\s/)

        if bare_cidr?(cleaned)
          raise InvalidIndicator, "cannot convert CIDR to a single IP: #{raw.inspect}"
        end

        if valid_ip?(cleaned)
          return IPAddr.new(cleaned).to_s
        end

        candidate = cleaned.match?(SCHEME_RE) ? cleaned : "http://#{cleaned}"
        host = parse_host_from_uri(candidate)
        if host.nil? || host.empty?
          raise InvalidIndicator, "cannot extract host from URL: #{raw.inspect}"
        end

        return IPAddr.new(host).to_s if valid_ip?(host)

        unless valid_hostname?(host, allow_single_label: cleaned.match?(SCHEME_RE))
          raise InvalidIndicator, "invalid host #{host.inspect} in URL: #{raw.inspect}"
        end

        host
      end

      # Resolves a URL to all of its IP addresses (IPv4 first, then IPv6).
      # URLs containing an IP literal are extracted directly without DNS.
      #
      # @param raw [String]
      # @return [Array<String>]
      # @raise [Spectre::InvalidIndicator, Spectre::ResolutionError]
      def resolve_all(raw)
        host = extract_host(raw)
        return [host] if valid_ip?(host)

        addresses = lookup_addresses(host)
        if addresses.empty?
          raise ResolutionError, "could not resolve host #{host.inspect} from #{raw.inspect}"
        end

        order_ips(addresses)
      end
      alias url_to_ips resolve_all

      # Resolves a URL to a single primary IP address (IPv4 preferred).
      #
      # @param raw [String]
      # @return [String]
      # @raise [Spectre::InvalidIndicator, Spectre::ResolutionError]
      def resolve(raw)
        resolve_all(raw).first
      end
      alias url_to_ip resolve

      private

      def refang(raw)
        str = raw.to_s.strip
        str = str.sub(/\Ahxxp(s?):\/\//i, 'http\1://')
        str = str.gsub("[.]", ".").gsub("[:]", ":")
        str
      end

      def bare_ip_or_cidr?(str)
        Models::Indicator.parse(str)
        true
      rescue InvalidIndicator
        false
      end

      def bare_cidr?(str)
        Models::Indicator.parse(str).cidr?
      rescue InvalidIndicator
        false
      end

      def valid_ip?(str)
        return false if str.include?("/")

        IPAddr.new(str)
        true
      rescue IPAddr::InvalidAddressError, ArgumentError
        false
      end

      def parse_host_from_uri(uri_str)
        uri = URI.parse(uri_str)
        host = uri.host
        return nil if host.nil? || host.empty?

        # Ruby's URI#host keeps square brackets on IPv6 literals: "[2001:db8::1]"
        host = host[1..-2] if host.start_with?("[") && host.end_with?("]")
        host = host.chomp(".")
        host.downcase
      rescue URI::InvalidURIError, ArgumentError
        nil
      end

      def valid_hostname?(host, allow_single_label: false)
        return false if host.empty? || host.length > 253

        labels = host.split(".", -1)
        return false if labels.any?(&:empty?)
        return false unless labels.all? { |l| l.match?(HOSTNAME_LABEL_RE) }

        if labels.size == 1
          return allow_single_label && labels.first.match?(TLD_LETTER_RE)
        end

        # Final TLD label must be at least 2 chars and contain a letter (excludes "999.1.1.1").
        tld = labels.last
        tld.length >= 2 && tld.match?(TLD_LETTER_RE)
      end

      def valid_domain_hostname?(host)
        valid_hostname?(host, allow_single_label: false)
      end

      def lookup_addresses(host)
        raw_addrs = (@resolver || default_resolver).getaddresses(host)
        Array(raw_addrs).filter_map do |addr|
          s = addr.to_s.strip
          next if s.empty?

          IPAddr.new(s).to_s
        rescue IPAddr::InvalidAddressError
          nil
        end.uniq
      rescue Resolv::ResolvError, Resolv::ResolvTimeout, IOError, SystemCallError => e
        raise ResolutionError, "DNS resolution for #{host} failed: #{e.message}"
      end

      def order_ips(addresses)
        v4, v6 = addresses.partition { |a| IPAddr.new(a).ipv4? }
        v4 + v6
      end

      def default_resolver
        Resolv.new([
                     Resolv::Hosts.new,
                     Resolv::DNS.new.tap { |d| d.timeouts = [2, 2] }
                   ])
      end
    end
  end
end
