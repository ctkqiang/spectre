# frozen_string_literal: true

require "ipaddr"
require "uri"

module Spectre
  module Services
    # Extracts, refangs, and deduplicates IOCs (IPv4, IPv6, URLs, domains,
    # MD5, SHA1, SHA256, CVEs) from raw logs, emails, or unstructured notes.
    class IocExtractor
      URL_RE    = /\b(?:https?|ftp):\/\/[^\s"'<>()\[\]{}]+/i
      IPV4_RE   = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/
      IPV6_RE   = /(?<![0-9a-f:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![0-9a-f:])/i
      CVE_RE    = /\bCVE-\d{4}-\d{4,}\b/i
      SHA256_RE = /\b[0-9a-f]{64}\b/i
      SHA1_RE   = /\b[0-9a-f]{40}\b/i
      MD5_RE    = /\b[0-9a-f]{32}\b/i
      DOMAIN_RE = /\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b/i

      FILE_EXTENSIONS = %w[
        exe dll sys bat cmd ps1 vbs js msi elf bin doc docx xls xlsx ppt pptx pdf
        txt log csv json xml yml yaml ini cfg conf html htm php asp aspx jsp
        png jpg jpeg gif bmp svg ico mp3 mp4 avi mov zip rar tar gz tgz 7z iso
        rb py go rs java class jar c cpp h hpp cs sh sql db sqlite sqlite3 mmdb
        eml msg pcap pcapng pem crt key
      ].freeze

      # @param text [String]
      # @param include_private [Boolean] whether to keep RFC1918/loopback IPs
      # @return [Hash] categorized IOC arrays + :all list of [type, value] pairs
      def extract(text, include_private: false)
        refanged = Defang.refang(text.to_s)

        urls = extract_urls(refanged)
        url_hosts = urls.filter_map do |u|
          URI.parse(u).host&.downcase&.chomp(".")
        rescue URI::InvalidURIError
          nil
        end

        ips = extract_ips(refanged, include_private: include_private)
        cves = refanged.scan(CVE_RE).map(&:upcase).uniq
        sha256s = refanged.scan(SHA256_RE).map(&:downcase).uniq
        # Exclude substrings of SHA256 from SHA1/MD5
        sha1s = refanged.scan(SHA1_RE).map(&:downcase).uniq.reject { |h| sha256s.any? { |s| s.include?(h) } }
        md5s = refanged.scan(MD5_RE).map(&:downcase).uniq.reject do |h|
          sha256s.any? { |s| s.include?(h) } || sha1s.any? { |s| s.include?(h) }
        end

        domains = extract_domains(refanged, exclude_ips: ips, url_hosts: url_hosts)

        all = []
        ips.each     { |v| all << [:ip, v] }
        urls.each    { |v| all << [:url, v] }
        domains.each { |v| all << [:domain, v] }
        sha256s.each { |v| all << [:sha256, v] }
        sha1s.each   { |v| all << [:sha1, v] }
        md5s.each    { |v| all << [:md5, v] }
        cves.each    { |v| all << [:cve, v] }

        {
          ips: ips,
          urls: urls,
          domains: domains,
          sha256: sha256s,
          sha1: sha1s,
          md5: md5s,
          cves: cves,
          all: all
        }
      end

      private

      def extract_urls(text)
        text.scan(URL_RE).filter_map do |raw|
          cleaned = raw.sub(/[.,;:!?)'"\]}>]+\z/, "")
          uri = URI.parse(cleaned)
          next if uri.host.nil? || uri.host.empty?

          cleaned
        rescue URI::InvalidURIError
          nil
        end.uniq
      end

      def extract_ips(text, include_private:)
        candidates = text.scan(IPV4_RE) + text.scan(IPV6_RE).select { |s| s.count(":") >= 2 }
        candidates.filter_map do |raw|
          ind = Models::Indicator.parse(raw)
          next if ind.cidr?
          next if !include_private && ind.private?

          ind.to_s
        rescue InvalidIndicator
          nil
        end.uniq
      end

      def extract_domains(text, exclude_ips:, url_hosts:)
        ip_set = exclude_ips.each_with_object({}) { |ip, h| h[ip] = true }
        host_set = url_hosts.each_with_object({}) { |d, h| h[d] = true }

        # Strip URLs first so we don't extract fragments from query strings, then add URL hosts explicitly
        stripped = text.gsub(URL_RE, " ")
        found = stripped.scan(DOMAIN_RE).map { |d| d.downcase.chomp(".") }
        found.concat(host_set.keys)

        found.uniq.reject do |dom|
          next true if ip_set[dom]
          next true if dom.match?(/\A\d+(?:\.\d+)+\z/)

          tld = dom.split(".").last
          FILE_EXTENSIONS.include?(tld)
        end
      end
    end
  end
end
