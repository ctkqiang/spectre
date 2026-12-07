# frozen_string_literal: true

require "ipaddr"

module Spectre
  module Models
    # A normalized IPv4/IPv6 address or network.
    #
    # Indicator is a value object: it knows how to parse itself, how to compare
    # containment, and how to project itself into the SQLite schema so that
    # containment queries are a single indexed range scan (no LIKE, no Ruby
    # side filtering of the whole table).
    class Indicator
      HEX_WIDTH_V6 = 32

      attr_reader :ip, :prefix

      # @param raw [String] "1.2.3.4", "1.2.3.0/24", "2001:db8::/32"
      # @raise [Spectre::InvalidIndicator]
      def initialize(raw)
        @ip = IPAddr.new(raw.to_s.strip)
        @prefix = @ip.prefix
      rescue IPAddr::InvalidAddressError, ArgumentError => e
        raise InvalidIndicator, "not a valid IP or CIDR: #{raw.inspect} (#{e.message})"
      end

      def self.parse(raw)
        new(raw)
      end

      def cidr?
        prefix != (ipv6? ? 128 : 32)
      end

      def ipv4?
        @ip.ipv4?
      end

      def ipv6?
        @ip.ipv6?
      end

      def family
        ipv6? ? 6 : 4
      end

      # -- projections used by Store::Schema -------------------------------

      def range_start_int
        ipv4? ? @ip.to_i : nil
      end

      def range_end_int
        ipv4? ? @ip.to_i + (2**(32 - prefix)) - 1 : nil
      end

      def range_start_hex
        ipv6? ? format("%0#{HEX_WIDTH_V6}x", @ip.to_i) : nil
      end

      def range_end_hex
        return nil unless ipv6?

        format("%0#{HEX_WIDTH_V6}x", @ip.to_i + (2**(128 - prefix)) - 1)
      end

      # True when this indicator covers +other+ (an IP string or Indicator).
      def cover?(other)
        target = other.is_a?(Indicator) ? other.ip : IPAddr.new(other.to_s)
        return false unless target.ipv4? == ipv4?

        @ip.include?(target)
      rescue IPAddr::InvalidAddressError
        false
      end

      # RFC1918 / loopback / link-local / reserved: never a hostile external IP.
      def private?
        @ip.private? || @ip.loopback? || @ip.link_local?
      end

      def to_s
        cidr? ? "#{@ip}/#{@prefix}" : @ip.to_s
      end

      def ==(other)
        other.is_a?(Indicator) && to_s == other.to_s
      end
      alias eql? ==

      def hash
        to_s.hash
      end

      def <=>(other)
        to_s <=> other.to_s
      end
    end
  end
end
