# frozen_string_literal: true

require "json"

module Spectre
  module Sources
    # TweetFeed (24h) — crowdsourced IOCs shared on X/Twitter (CSV, keyless).
    # Format (no header): date,user,type,value,tags,tweet_url
    class TweetFeed24h < Base
      source key: "tweetfeed_24h",
             name: "TweetFeed (24h)",
             url: "https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/today.csv",
             kind: :multi,
             category: :aggregated,
             weight: 20,
             group: "Multi-Type Aggregators",
             format: :csv,
             ioc_types: %i[ip domain url sha256 md5],
             frequency: "15 mins"

      def parse(body)
        found = []
        csv_rows(body) do |row|
          next if row.size < 4

          user  = row[1]
          raw_t = row[2].downcase
          val   = row[3]
          tags  = row[4].to_s

          note_parts = []
          note_parts << tags unless tags.empty?
          note_parts << "(#{user})" unless user.empty?
          note = note_parts.empty? ? "tweetfeed" : note_parts.join(" ")

          case raw_t
          when "ip", "ipv4", "ipv6"
            found << entry(val, type: :ip, note: note) if valid_ip?(val)
          when "domain"
            dom = val.downcase.chomp(".")
            found << entry(dom, type: :domain, note: note) if valid_domain?(dom)
          when "url"
            found << entry(val, type: :url, note: note) if valid_url?(val)
          when "sha256", "sha1", "md5"
            h = val.downcase
            htype = classify_hash(h)
            found << entry(h, type: htype, note: note) if htype
          end
        end
        found
      end
    end

    # TweetFeed (7d) — last 7 days of crowdsourced IOCs.
    class TweetFeed7d < TweetFeed24h
      source key: "tweetfeed_7d",
             name: "TweetFeed (7d)",
             url: "https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/week.csv",
             kind: :multi,
             category: :aggregated,
             weight: 18,
             group: "Multi-Type Aggregators",
             format: :csv,
             ioc_types: %i[ip domain url sha256 md5],
             frequency: "15 mins"
    end

    # TweetFeed (30d) — last 30 days of crowdsourced IOCs.
    class TweetFeed30d < TweetFeed24h
      source key: "tweetfeed_30d",
             name: "TweetFeed (30d)",
             url: "https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/month.csv",
             kind: :multi,
             category: :aggregated,
             weight: 15,
             group: "Multi-Type Aggregators",
             format: :csv,
             ioc_types: %i[ip domain url sha256 md5],
             frequency: "15 mins"
    end

    # abuse.ch MalwareBazaar Recent — recent malware sample SHA256 hashes (TXT).
    class MalwareBazaarRecent < Base
      source key: "malwarebazaar_recent",
             name: "abuse.ch MalwareBazaar Recent",
             url: "https://bazaar.abuse.ch/export/txt/sha256/recent/",
             kind: :hash,
             category: :malware,
             weight: 40,
             group: "Multi-Type Aggregators",
             format: :txt,
             ioc_types: %i[sha256],
             frequency: "Hourly"

      def parse(body)
        parse_hash_list(body, note: "malwarebazaar sha256", expected_type: :sha256)
      end
    end

    # abuse.ch ThreatFox Recent — recent SHA256 IOC export (CSV).
    # Standard columns: first_seen_utc, ioc_id, ioc_value, ioc_type, threat_type,
    # fk_malware, malware_alias, malware_printable, last_seen_utc, confidence_level, ...
    class ThreatFoxRecent < Base
      source key: "threatfox_recent",
             name: "abuse.ch ThreatFox Recent",
             url: "https://threatfox.abuse.ch/export/csv/sha256/recent/",
             kind: :hash,
             category: :malware,
             weight: 40,
             group: "Multi-Type Aggregators",
             format: :csv,
             ioc_types: %i[sha256],
             frequency: "Hourly"

      def parse(body)
        found = []
        csv_rows(body) do |row|
          hash_val = row[2]&.downcase
          hash_val = row.find { |cell| cell.match?(SHA256) }&.downcase unless hash_val&.match?(SHA256)
          next unless hash_val&.match?(SHA256)

          malware = row[7].to_s
          threat  = row[4].to_s
          note    = [malware, threat].reject(&:empty?).join(" - ")
          note    = "threatfox sha256" if note.empty?

          conf = row[9].to_s
          score = conf.match?(/\A\d+\z/) ? conf.to_i : nil
          found << entry(hash_val, type: :sha256, score: score, note: note)
        end
        found
      end
    end

    # abuse.ch SSLBL IP Blacklist — Botnet C2 IPs associated with malicious SSL certs (CSV).
    # Format: Firstseen,DstIP,DstPort
    class SslblIp < Base
      source key: "sslbl_ip",
             name: "abuse.ch SSLBL IP Blacklist",
             url: "https://sslbl.abuse.ch/blacklist/sslipblacklist.csv",
             kind: :ip,
             category: :c2,
             weight: 40,
             group: "Multi-Type Aggregators",
             format: :csv,
             ioc_types: %i[ip],
             frequency: "15 mins"

      def parse(body)
        found = []
        csv_rows(body) do |row|
          next if row.size < 2

          ip = row[1]
          next unless valid_ip?(ip)

          port = row[2].to_s
          note = port.empty? ? "sslbl c2" : "sslbl c2 (port #{port})"
          found << entry(ip, type: :ip, note: note)
        end
        found
      end
    end

    # abuse.ch SSLBL JA3 Fingerprints — malicious TLS JA3 MD5 fingerprints (CSV).
    # Format: ja3_md5,Firstseen,Lastseen,Listingreason
    class SslblJa3 < Base
      source key: "sslbl_ja3",
             name: "abuse.ch SSLBL JA3 Fingerprints",
             url: "https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv",
             kind: :ja3,
             category: :c2,
             weight: 35,
             group: "Multi-Type Aggregators",
             format: :csv,
             ioc_types: %i[ja3],
             frequency: "Hourly"

      def parse(body)
        found = []
        csv_rows(body) do |row|
          ja3 = row[0].to_s.downcase
          next unless ja3.match?(MD5)

          reason = row[3].to_s
          note = reason.empty? ? "sslbl ja3" : reason
          found << entry(ja3, type: :ja3, note: note)
        end
        found
      end
    end

    # ThreatCluster Combined — multi-type public IOC CSV (`type,value`).
    class ThreatClusterCombined < Base
      source key: "threatcluster_combined",
             name: "ThreatCluster Combined",
             url: "https://threatcluster.io/api/iocs/public/feed.csv",
             kind: :multi,
             category: :aggregated,
             weight: 25,
             group: "Multi-Type Aggregators",
             format: :csv,
             ioc_types: %i[ip domain hash],
             frequency: "Daily"

      def parse(body)
        found = []
        csv_rows(body) do |row|
          next if row.size < 2

          raw_type = row[0].downcase
          val      = row[1]
          next if raw_type == "type" && val.downcase == "value"

          case raw_type
          when "ip", "ipv4", "ipv6"
            found << entry(val, type: :ip, note: "threatcluster #{raw_type}") if valid_ip?(val)
          when "domain", "hostname"
            dom = val.downcase.chomp(".")
            found << entry(dom, type: :domain, note: "threatcluster domain") if valid_domain?(dom)
          when "url"
            found << entry(val, type: :url, note: "threatcluster url") if valid_url?(val)
          when "hash", "sha256", "sha1", "md5"
            h = val.downcase
            htype = classify_hash(h)
            found << entry(h, type: htype, note: "threatcluster #{htype}") if htype
          end
        end
        found
      end
    end

    # ThreatCluster Domains — public malicious domains (TXT).
    class ThreatClusterDomains < Base
      source key: "threatcluster_domains",
             name: "ThreatCluster Domains",
             url: "https://threatcluster.io/api/iocs/public/domains.txt",
             kind: :domain,
             category: :aggregated,
             weight: 25,
             group: "Multi-Type Aggregators",
             format: :txt,
             ioc_types: %i[domain],
             frequency: "Daily"

      def parse(body)
        parse_domain_list(body, note: "threatcluster domain")
      end
    end

    # ThreatCluster IPs — public malicious IPv4/IPv6 addresses (TXT).
    class ThreatClusterIps < Base
      source key: "threatcluster_ips",
             name: "ThreatCluster IPs",
             url: "https://threatcluster.io/api/iocs/public/ips.txt",
             kind: :ip,
             category: :aggregated,
             weight: 25,
             group: "Multi-Type Aggregators",
             format: :txt,
             ioc_types: %i[ip],
             frequency: "Daily"

      def parse(body)
        parse_ip_list(body, note: "threatcluster ip")
      end
    end

    # ThreatCluster Hashes — public malicious MD5/SHA1/SHA256 file hashes (TXT).
    class ThreatClusterHashes < Base
      source key: "threatcluster_hashes",
             name: "ThreatCluster Hashes",
             url: "https://threatcluster.io/api/iocs/public/hashes.txt",
             kind: :hash,
             category: :aggregated,
             weight: 25,
             group: "Multi-Type Aggregators",
             format: :txt,
             ioc_types: %i[hash],
             frequency: "Daily"

      def parse(body)
        parse_hash_list(body, note: "threatcluster hash")
      end
    end

    # ThreatClaw Community MISP Feed — MISP JSON events (IP, Domain, URL, Hash).
    class ThreatClawMisp < Base
      source key: "threatclaw_misp",
             name: "ThreatClaw Community MISP Feed",
             url: "https://get.threatclaw.io/api/misp-feed",
             kind: :multi,
             category: :aggregated,
             weight: 25,
             group: "Multi-Type Aggregators",
             format: :json,
             ioc_types: %i[ip domain url hash],
             frequency: "Daily"

      def parse(body)
        data = JSON.parse(body)
        events = extract_events(data)
        found = []

        events.each do |ev|
          event = ev.is_a?(Hash) && ev["Event"].is_a?(Hash) ? ev["Event"] : ev
          next unless event.is_a?(Hash)

          info = event["info"].to_s.strip
          attrs = Array(event["Attribute"] || event["attributes"])
          Array(event["Object"] || event["objects"]).each do |obj|
            attrs.concat(Array(obj["Attribute"] || obj["attributes"])) if obj.is_a?(Hash)
          end

          attrs.each do |attr|
            next unless attr.is_a?(Hash)

            parse_misp_attribute(attr, info, found)
          end
        end

        found
      rescue JSON::ParserError
        []
      end

      private

      def extract_events(data)
        case data
        when Array then data
        when Hash
          return [data["Event"]] if data["Event"].is_a?(Hash)
          return data["events"] if data["events"].is_a?(Array)
          return data["response"] if data["response"].is_a?(Array)
          return [data] if data["Attribute"].is_a?(Array) || data["attributes"].is_a?(Array)

          []
        else
          []
        end
      end

      def parse_misp_attribute(attr, event_info, out)
        type = attr["type"].to_s.downcase
        val  = attr["value"].to_s.strip
        return if val.empty?

        comment = attr["comment"].to_s.strip
        note = [event_info, comment].reject(&:empty?).first || "threatclaw misp"

        case type
        when "ip-src", "ip-dst"
          out << entry(val, type: :ip, note: note) if valid_ip?(val)
        when "ip-src|port", "ip-dst|port"
          ip = val.split("|", 2).first
          out << entry(ip, type: :ip, note: note) if valid_ip?(ip)
        when "domain", "hostname"
          dom = val.downcase.chomp(".")
          out << entry(dom, type: :domain, note: note) if valid_domain?(dom)
        when "domain|ip"
          dom, ip = val.split("|", 2)
          dom = dom.to_s.downcase.chomp(".")
          out << entry(dom, type: :domain, note: note) if valid_domain?(dom)
          out << entry(ip, type: :ip, note: note) if valid_ip?(ip)
        when "url", "uri"
          out << entry(val, type: :url, note: note) if valid_url?(val)
        when "sha256", "sha1", "md5"
          h = val.downcase
          htype = classify_hash(h)
          out << entry(h, type: htype, note: note) if htype
        when "filename|sha256", "filename|sha1", "filename|md5"
          h = val.split("|", 2).last.to_s.downcase
          htype = classify_hash(h)
          out << entry(h, type: htype, note: note) if htype
        when "ja3-fingerprint-md5"
          h = val.downcase
          out << entry(h, type: :ja3, note: note) if h.match?(MD5)
        when "vulnerability"
          out << entry(val.upcase, type: :cve, note: note) if val.match?(CVE_RE)
        end
      end
    end
  end
end
