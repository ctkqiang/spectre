# frozen_string_literal: true

require "ipaddr"
require "uri"

module Spectre
  module Models
    # Unified IOC value object supporting IPs, CIDRs, domains, URLs, file hashes
    # (MD5, SHA1, SHA256), JA3 fingerprints, CVEs, and URI paths.
    class Ioc
      CVE_RE      = /\ACVE-\d{4}-\d{4,}\z/i
      SHA256_RE   = /\A[0-9a-f]{64}\z/i
      SHA1_RE     = /\A[0-9a-f]{40}\z/i
      HEX32_RE    = /\A[0-9a-f]{32}\z/i
      SCHEME_RE   = /\A[a-z][a-z0-9+\-.]*:\/\//i
      HOSTNAME_RE = /\A(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\z/i

      attr_reader :type, :value, :raw, :indicator

      def initialize(type:, value:, raw: nil, indicator: nil)
        @type      = type.to_sym
        @value     = value
        @raw       = raw || value
        @indicator = indicator
      end

      # Auto-detect and normalize any supported IOC string.
      # @param raw [String]
      # @param hint [Symbol, String, nil] optional type hint (e.g. :ja3, :md5)
      # @return [Spectre::Models::Ioc]
      def self.parse(raw, hint: nil)
        str = Services::Defang.refang(raw.to_s.strip)
        raise InvalidIndicator, "empty indicator" if str.empty?
        raise InvalidIndicator, "invalid indicator (contains whitespace): #{raw.inspect}" if str.match?(/\s/)

        if hint
          return build_with_hint(str, raw, hint.to_sym)
        end

        # 1. IP or CIDR
        begin
          ind = Indicator.parse(str)
          return new(type: ind.cidr? ? :cidr : :ip, value: ind.to_s, raw: raw.to_s.strip, indicator: ind)
        rescue InvalidIndicator
          # fall through
        end

        # 2. CVE
        return new(type: :cve, value: str.upcase, raw: raw.to_s.strip) if str.match?(CVE_RE)

        # 3. Hashes & JA3
        return new(type: :sha256, value: str.downcase, raw: raw.to_s.strip) if str.match?(SHA256_RE)
        return new(type: :sha1,   value: str.downcase, raw: raw.to_s.strip) if str.match?(SHA1_RE)
        return new(type: :md5,    value: str.downcase, raw: raw.to_s.strip) if str.match?(HEX32_RE)

        # 4. URI path (e.g. /.git/config, /wp-login.php)
        if str.start_with?("/") && str.length > 1
          return new(type: :uri_path, value: str, raw: raw.to_s.strip)
        end

        # 5. URL (has scheme or host/path)
        if str.match?(SCHEME_RE)
          uri = URI.parse(str)
          raise InvalidIndicator, "invalid URL: #{raw.inspect}" if uri.host.nil? || uri.host.empty?

          return new(type: :url, value: str, raw: raw.to_s.strip)
        end

        # Scheme-less URL with path or port (e.g. evil.com/drop or 1.2.3.4:8080/x)
        if str.include?("/") || str.include?(":")
          uri = URI.parse("http://#{str}")
          host = uri.host&.downcase&.chomp(".")
          if host && !host.empty? && (host.match?(HOSTNAME_RE) || valid_ip?(host))
            return new(type: :url, value: str, raw: raw.to_s.strip)
          end
        end

        # 6. Domain
        cleaned_host = str.downcase.chomp(".")
        if cleaned_host.match?(HOSTNAME_RE)
          return new(type: :domain, value: cleaned_host, raw: raw.to_s.strip)
        end

        raise InvalidIndicator, "unrecognized indicator: #{raw.inspect}"
      rescue URI::InvalidURIError
        raise InvalidIndicator, "invalid URL or indicator: #{raw.inspect}"
      end

      def self.build_with_hint(str, raw, hint)
        case hint
        when :ip, :cidr
          ind = Indicator.parse(str)
          new(type: ind.cidr? ? :cidr : :ip, value: ind.to_s, raw: raw.to_s.strip, indicator: ind)
        when :ja3, :md5, :sha1, :sha256, :hash
          new(type: hint, value: str.downcase, raw: raw.to_s.strip)
        when :cve
          raise InvalidIndicator, "invalid CVE: #{raw.inspect}" unless str.match?(CVE_RE)

          new(type: :cve, value: str.upcase, raw: raw.to_s.strip)
        when :domain
          new(type: :domain, value: str.downcase.chomp("."), raw: raw.to_s.strip)
        when :url, :uri_path
          new(type: hint, value: str, raw: raw.to_s.strip)
        else
          parse(raw)
        end
      end
      private_class_method :build_with_hint

      def self.valid_ip?(str)
        return false if str.include?("/")

        IPAddr.new(str)
        true
      rescue IPAddr::InvalidAddressError, ArgumentError
        false
      end
      private_class_method :valid_ip?

      def ip?       = type == :ip
      def cidr?     = type == :cidr
      def domain?   = type == :domain
      def url?      = type == :url
      def cve?      = type == :cve
      def ja3?      = type == :ja3
      def uri_path? = type == :uri_path
      def hash?     = %i[md5 sha1 sha256 hash].include?(type)
      def private?  = indicator ? indicator.private? : false
      def ipv4?     = indicator ? indicator.ipv4? : false
      def ipv6?     = indicator ? indicator.ipv6? : false

      def to_s = value

      def ==(other)
        other.is_a?(Ioc) && type == other.type && value == other.value
      end
      alias eql? ==

      def hash
        [type, value].hash
      end
    end
  end
end
