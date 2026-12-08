# frozen_string_literal: true

require "csv"
require "ipaddr"
require "uri"

module Spectre
  module Sources
    # One entry produced by parsing a feed body.
    # +type+ is optional for single-type IP/CIDR feeds (defaults to the source's kind).
    Entry = Struct.new(:value, :type, :score, :note, keyword_init: true)

    # Base class for every keyless OSINT source.
    #
    # Subclasses declare their identity with the +source+ class macro and
    # implement #parse, turning a raw HTTP body into an Array<Entry>. The
    # registry instantiates them; the sync command drives them.
    class Base
      class NotImplementedError < Spectre::Error; end

      IPV4   = /\A\d{1,3}(?:\.\d{1,3}){3}\z/.freeze
      SHA256 = /\A[0-9a-fA-F]{64}\z/.freeze
      SHA1   = /\A[0-9a-fA-F]{40}\z/.freeze
      MD5    = /\A[0-9a-fA-F]{32}\z/.freeze
      DOMAIN = /\A(?=.{1,253}\z)(?:[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?\.)+[a-zA-Z]{2,63}\z/.freeze
      CVE_RE = /\ACVE-\d{4}-\d{4,}\z/i.freeze

      class << self
        attr_reader :key, :name, :url, :kind, :category, :weight,
                    :group, :format, :ioc_types, :frequency

        # @param key       [String] stable identifier used as the feeds.source_key
        # @param name      [String] human readable name
        # @param url       [String] keyless endpoint
        # @param kind      [Symbol] :ip, :cidr, :domain, :url, :hash, :ja3, :uri_path, :cve, :multi, :catalog, :stix
        # @param category  [Symbol] hostile / c2 / scanner / anonymizer / aggregated / phishing / malware / vuln / catalog / knowledge
        # @param weight    [Integer] contribution to the triage score
        # @param group     [String] high-level feed category shown in listings
        # @param format    [Symbol] :txt, :csv, :json, :stix
        # @param ioc_types [Array<Symbol>] IOC types emitted by this source
        # @param frequency [String] upstream refresh cadence (e.g. "15 mins", "Hourly", "Daily")
        def source(key:, name:, url:, kind: :ip, category: :hostile, weight: 10,
                   group: nil, format: :txt, ioc_types: nil, frequency: nil)
          @key       = key
          @name      = name
          @url       = url
          @kind      = kind
          @category  = category
          @weight    = weight
          @group     = group || "Core Blocklists"
          @format    = format
          @ioc_types = Array(ioc_types || [kind]).map(&:to_sym).freeze
          @frequency = frequency || "Daily"
        end

        def ip_capable?
          %i[ip cidr].include?(@kind) || (@ioc_types & %i[ip cidr]).any?
        end

        def ioc_capable?
          return false if @kind == :stix

          !%i[ip cidr].include?(@kind) || (@ioc_types - %i[ip cidr]).any?
        end
      end

      def key         = self.class.key
      def name        = self.class.name
      def url         = self.class.url
      def kind        = self.class.kind
      def category    = self.class.category
      def weight      = self.class.weight
      def group       = self.class.group
      def format      = self.class.format
      def ioc_types   = self.class.ioc_types
      def frequency   = self.class.frequency
      def ip_capable? = self.class.ip_capable?
      def ioc_capable? = self.class.ioc_capable?

      # @param body [String]
      # @return [Array<Spectre::Sources::Entry>]
      def parse(body)
        raise NotImplementedError, "#{self.class} must implement #parse"
      end

      protected

      def entry(value, type: nil, score: nil, note: nil)
        Entry.new(value: value, type: type, score: score, note: note)
      end

      # Yields every non-comment, non-blank line of a text feed.
      def data_lines(body)
        body.to_s.scrub.each_line do |line|
          line = line.strip
          next if line.empty? || line.start_with?("#", ";", "//")

          yield line
        end
      end

      # Yields parsed CSV rows for non-comment, non-blank lines, tolerating malformed lines.
      def csv_rows(body, col_sep: ",")
        data_lines(body) do |line|
          row = begin
            CSV.parse_line(line, col_sep: col_sep)
          rescue CSV::MalformedCSVError
            line.split(col_sep).map { |c| c.strip.delete_prefix('"').delete_suffix('"') }
          end
          next if row.nil? || row.empty?

          yield row.map { |cell| cell.to_s.strip }
        end
      end

      # Shared parser for feeds that are a plain list of IPv4 addresses.
      def parse_ipv4_list(body, note:)
        found = []
        data_lines(body) do |line|
          value = line.split(/\s+/).first
          next unless value&.match?(IPV4) && valid_ip?(value)

          found << entry(value, type: :ip, note: note)
        end
        found
      end

      # Shared parser for feeds that are a plain list of IPv4 or IPv6 addresses.
      def parse_ip_list(body, note:)
        found = []
        data_lines(body) do |line|
          value = line.split(/\s+/).first
          next unless valid_ip?(value)

          found << entry(value, type: :ip, note: note)
        end
        found
      end

      # Shared parser for feeds that are a plain list of CIDRs.
      def parse_cidr_list(body, note: nil)
        found = []
        data_lines(body) do |line|
          value = line.split(/\s+/).first
          next unless cidr?(value)

          found << entry(value, type: :cidr, note: note)
        end
        found
      end

      # Shared parser for feeds that are a plain list of domains.
      def parse_domain_list(body, note:)
        found = []
        data_lines(body) do |line|
          value = line.split(/\s+/).first.to_s.downcase.chomp(".")
          next unless valid_domain?(value)

          found << entry(value, type: :domain, note: note)
        end
        found
      end

      # Shared parser for feeds that are a plain list of URLs.
      def parse_url_list(body, note:)
        found = []
        data_lines(body) do |line|
          value = line.split(/\s+/).first.to_s
          next unless valid_url?(value)

          found << entry(value, type: :url, note: note)
        end
        found
      end

      # Shared parser for feeds that are a plain list of hex file hashes.
      def parse_hash_list(body, note:, expected_type: nil)
        found = []
        data_lines(body) do |line|
          value = line.split(/\s+/).first.to_s.downcase
          hash_type = classify_hash(value)
          next unless hash_type
          next if expected_type && hash_type != expected_type

          found << entry(value, type: hash_type, note: note)
        end
        found
      end

      def valid_ip?(value)
        str = value.to_s.strip
        return false if str.empty? || str.include?("/")
        return false unless str.include?(".") || str.include?(":")

        IPAddr.new(str)
        true
      rescue IPAddr::InvalidAddressError
        false
      end

      def cidr?(value)
        str = value.to_s.strip
        return false unless str.include?(".") || str.include?(":")

        IPAddr.new(str)
        true
      rescue IPAddr::InvalidAddressError
        false
      end

      def valid_domain?(value)
        str = value.to_s.strip.downcase.chomp(".")
        return false if str.empty? || valid_ip?(str)

        str.match?(DOMAIN)
      end

      def valid_url?(value)
        str = value.to_s.strip
        return false unless str.match?(%r{\Ahttps?://\S+}i)

        uri = URI.parse(str)
        uri.is_a?(URI::HTTP) && !uri.host.to_s.empty?
      rescue URI::InvalidURIError
        false
      end

      def classify_hash(value)
        str = value.to_s.strip
        return :sha256 if str.match?(SHA256)
        return :sha1   if str.match?(SHA1)
        return :md5    if str.match?(MD5)

        nil
      end

      def extract_host_from_url(url)
        uri = URI.parse(url.to_s.strip)
        uri.host&.downcase&.chomp(".")
      rescue URI::InvalidURIError
        nil
      end
    end
  end
end
