# frozen_string_literal: true

require "ipaddr"

module Spectre
  module Sources
    # One entry produced by parsing a feed body.
    Entry = Struct.new(:value, :score, :note, keyword_init: true)

    # Base class for every keyless OSINT source.
    #
    # Subclasses declare their identity with the +source+ class macro and
    # implement #parse, turning a raw HTTP body into an Array<Entry>. The
    # registry instantiates them; the sync command drives them.
    class Base
      class NotImplementedError < Spectre::Error; end

      class << self
        attr_reader :key, :name, :url, :kind, :category, :weight

        # @param key    [String] stable identifier used as the feeds.source_key
        # @param name   [String] human readable name
        # @param url    [String] keyless endpoint
        # @param kind   [Symbol] :ip, :cidr or :stix
        # @param category [Symbol] hostile / c2 / scanner / anonymizer / aggregated
        # @param weight [Integer] contribution to the triage score
        def source(key:, name:, url:, kind: :ip, category: :hostile, weight: 10)
          @key = key
          @name = name
          @url = url
          @kind = kind
          @category = category
          @weight = weight
        end
      end

      def key = self.class.key
      def name = self.class.name
      def url = self.class.url
      def kind = self.class.kind
      def category = self.class.category
      def weight = self.class.weight

      # @param body [String]
      # @return [Array<Spectre::Sources::Entry>]
      def parse(body)
        raise NotImplementedError, "#{self.class} must implement #parse"
      end

      protected

      def entry(value, score: nil, note: nil)
        Entry.new(value: value, score: score, note: note)
      end

      # Yields every non-comment, non-blank line of a text feed.
      def data_lines(body)
        body.each_line do |line|
          line = line.strip
          next if line.empty? || line.start_with?("#", ";", "//")

          yield line
        end
      end

      IPV4 = /\A\d{1,3}(?:\.\d{1,3}){3}\z/.freeze

      # Shared parser for feeds that are a plain list of IPv4 addresses.
      def parse_ipv4_list(body, note:)
        found = []
        data_lines(body) do |line|
          value = line.split(/\s+/).first
          next unless value.match?(IPV4)

          found << entry(value, note: note)
        end
        found
      end

      # Shared parser for feeds that are a plain list of CIDRs.
      def parse_cidr_list(body, note: nil)
        found = []
        data_lines(body) do |line|
          value = line.split(/\s+/).first
          next unless cidr?(value)

          found << entry(value, note: note)
        end
        found
      end

      def cidr?(value)
        IPAddr.new(value.to_s)
        true
      rescue IPAddr::InvalidAddressError
        false
      end
    end
  end
end
