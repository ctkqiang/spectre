# frozen_string_literal: true

require "json"

module Spectre
  module Sources
    # Carpathian Malicious IPs — active scanner/attacker IP blocklist (TXT).
    class CarpathianIps < Base
      source key: "carpathian_ips",
             name: "Carpathian Malicious IPs",
             url: "https://api.carpathian.ai/public/threat-intel/blocklist.txt",
             kind: :ip,
             category: :scanner,
             weight: 25,
             group: "Scanner & Edge Blocklists",
             format: :txt,
             ioc_types: %i[ip],
             frequency: "Hourly"

      def parse(body)
        parse_ip_list(body, note: "carpathian malicious ip")
      end
    end

    # Carpathian Probed Exploit Paths — actively scanned/exploited URI paths (JSON).
    # Format: {"entries": [{"path": "/.git/config", "category": "git", "event_count": 1194, "unique_ips": 847}]}
    class CarpathianPaths < Base
      source key: "carpathian_paths",
             name: "Carpathian Probed Exploit Paths",
             url: "https://api.carpathian.ai/public/threat-intel/paths.json",
             kind: :uri_path,
             category: :scanner,
             weight: 20,
             group: "Scanner & Edge Blocklists",
             format: :json,
             ioc_types: %i[uri_path],
             frequency: "Hourly"

      def parse(body)
        data = JSON.parse(body)
        items = data.is_a?(Hash) ? Array(data["entries"]) : Array(data)

        items.filter_map do |item|
          next unless item.is_a?(Hash)

          path = item["path"].to_s.strip
          next if path.empty?

          cat = item["category"].to_s.strip
          uniq_ips = item["unique_ips"]
          events = item["event_count"]

          parts = []
          parts << cat unless cat.empty?
          parts << "#{uniq_ips} unique IPs" if uniq_ips
          note = parts.empty? ? "carpathian exploit path" : parts.join(" · ")

          entry(path, type: :uri_path, score: events&.to_i, note: note)
        end
      rescue JSON::ParserError
        []
      end
    end

    # CISA Known Exploited Vulnerabilities (KEV) catalog (JSON).
    # Format: {"vulnerabilities": [{"cveID": "CVE-...", "vendorProject": "...", "product": "...", ...}]}
    class CisaKev < Base
      source key: "cisa_kev",
             name: "CISA Known Exploited Vulnerabilities (KEV)",
             url: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
             kind: :cve,
             category: :vuln,
             weight: 0,
             group: "Scanner & Edge Blocklists",
             format: :json,
             ioc_types: %i[cve],
             frequency: "Daily"

      def parse(body)
        data = JSON.parse(body)
        vulns = data.is_a?(Hash) ? Array(data["vulnerabilities"]) : []

        vulns.filter_map do |v|
          next unless v.is_a?(Hash)

          cve = v["cveID"].to_s.strip.upcase
          next unless cve.match?(CVE_RE)

          vendor = v["vendorProject"].to_s.strip
          product = v["product"].to_s.strip
          name = v["vulnerabilityName"].to_s.strip
          ransomware = v["knownRansomwareCampaignUse"].to_s.strip.casecmp?("known")

          summary = [vendor, product].reject(&:empty?).join(" ")
          note = summary.empty? ? name : "#{summary}: #{name}"
          note = "#{note} [ransomware]" if ransomware
          note = "cisa kev" if note.empty?

          entry(cve, type: :cve, note: note)
        end
      rescue JSON::ParserError
        []
      end
    end
  end
end
