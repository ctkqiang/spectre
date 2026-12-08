# frozen_string_literal: true

module Spectre
  module Sources
    # C2IntelFeeds Domains — C2 domains identified by drb-ra (CSV).
    # Format: #domain,ioc
    class C2IntelDomains < Base
      source key: "c2intel_domains",
             name: "C2IntelFeeds Domains",
             url: "https://raw.githubusercontent.com/drb-ra/C2IntelFeeds/master/feeds/domainC2s.csv",
             kind: :domain,
             category: :c2,
             weight: 40,
             group: "C2 & Botnet Infrastructure",
             format: :csv,
             ioc_types: %i[domain],
             frequency: "Daily"

      def parse(body)
        found = []
        csv_rows(body) do |row|
          dom = row[0].to_s.downcase.chomp(".")
          next unless valid_domain?(dom)

          note = row[1].to_s.empty? ? "c2intelfeeds domain" : row[1]
          found << entry(dom, type: :domain, note: note)
        end
        found
      end
    end

    # C2IntelFeeds 30d Filtered — C2 domains with URI paths and resolved IPs (CSV).
    # Format: #domain,ioc,uri_path,ip
    class C2Intel30d < Base
      source key: "c2intel_30d",
             name: "C2IntelFeeds 30d Filtered",
             url: "https://raw.githubusercontent.com/drb-ra/C2IntelFeeds/master/feeds/domainC2swithURLwithIP-30day-filter-abused.csv",
             kind: :multi,
             category: :c2,
             weight: 45,
             group: "C2 & Botnet Infrastructure",
             format: :csv,
             ioc_types: %i[domain url ip],
             frequency: "Daily"

      def parse(body)
        found = []
        csv_rows(body) do |row|
          dom = row[0].to_s.downcase.chomp(".")
          ioc = row[1].to_s
          uri_path = row[2].to_s
          ip = row[3].to_s

          note = ioc.empty? ? "c2intelfeeds 30d" : ioc

          if valid_domain?(dom)
            found << entry(dom, type: :domain, note: note)
            unless uri_path.empty?
              full_url = uri_path.start_with?("http://", "https://") ? uri_path : "https://#{dom}#{uri_path.start_with?('/') ? uri_path : "/#{uri_path}"}"
              found << entry(full_url, type: :url, note: note) if valid_url?(full_url)
            end
          end

          if valid_ip?(ip)
            ip_note = dom.empty? ? note : "#{note} (#{dom})"
            found << entry(ip, type: :ip, note: ip_note)
          end
        end
        found
      end
    end

    # ThreatView Cobalt Strike C2 — high-confidence Cobalt Strike C2 IPs and domains (TXT).
    class ThreatViewCobaltStrike < Base
      source key: "threatview_cobaltstrike",
             name: "ThreatView Cobalt Strike C2",
             url: "https://threatview.io/Downloads/High-Confidence-CobaltStrike-C2%20-Feeds.txt",
             kind: :multi,
             category: :c2,
             weight: 45,
             group: "C2 & Botnet Infrastructure",
             format: :txt,
             ioc_types: %i[ip domain],
             frequency: "Daily"

      def parse(body)
        found = []
        data_lines(body) do |line|
          token = line.split(/\s+/).first.to_s
          if valid_ip?(token)
            found << entry(token, type: :ip, note: "threatview cobalt strike c2")
          elsif valid_domain?(token)
            found << entry(token.downcase.chomp("."), type: :domain, note: "threatview cobalt strike c2")
          end
        end
        found
      end
    end

    # ThreatView High-Confidence IPs — high-confidence malicious IPs (TXT).
    class ThreatViewIps < Base
      source key: "threatview_ips",
             name: "ThreatView High-Confidence IPs",
             url: "https://threatview.io/Downloads/IP-High-Confidence-Feed.txt",
             kind: :ip,
             category: :c2,
             weight: 35,
             group: "C2 & Botnet Infrastructure",
             format: :txt,
             ioc_types: %i[ip],
             frequency: "Daily"

      def parse(body)
        parse_ip_list(body, note: "threatview high-confidence ip")
      end
    end

    # ThreatView High-Confidence Domains — high-confidence malicious domains (TXT).
    class ThreatViewDomains < Base
      source key: "threatview_domains",
             name: "ThreatView High-Confidence Domains",
             url: "https://threatview.io/Downloads/DOMAIN-High-Confidence-Feed.txt",
             kind: :domain,
             category: :c2,
             weight: 35,
             group: "C2 & Botnet Infrastructure",
             format: :txt,
             ioc_types: %i[domain],
             frequency: "Daily"

      def parse(body)
        parse_domain_list(body, note: "threatview high-confidence domain")
      end
    end
  end
end
