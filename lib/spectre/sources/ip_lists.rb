# frozen_string_literal: true

module Spectre
  module Sources
    # Feodo Tracker — Botnet C2 IP blocklist (abuse.ch, keyless).
    class Feodo < Base
      source key: "feodo",
             name: "Feodo Tracker C2 IPs",
             url: "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
             kind: :ip,
             category: :c2,
             weight: 45,
             group: "C2 & Botnet Infrastructure",
             format: :txt,
             ioc_types: %i[ip],
             frequency: "Hourly"

      def parse(body)
        parse_ipv4_list(body, note: "feodo c2")
      end
    end

    # Emerging Threats — compromised hosts (Proofpoint, keyless).
    class EmergingThreats < Base
      source key: "et_compromised",
             name: "Emerging Threats Compromised IPs",
             url: "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
             kind: :ip,
             category: :hostile,
             weight: 35,
             group: "Scanner & Edge Blocklists",
             format: :txt,
             ioc_types: %i[ip],
             frequency: "Daily"

      def parse(body)
        parse_ipv4_list(body, note: "et compromised")
      end
    end

    # CINS Score — badguys list (keyless).
    class CINS < Base
      source key: "cins",
             name: "CINS Score Badguys",
             url: "https://cinsscore.com/list/ci-badguys.txt",
             kind: :ip,
             category: :scanner,
             weight: 25,
             group: "Scanner & Edge Blocklists",
             format: :txt,
             ioc_types: %i[ip],
             frequency: "Daily"

      def parse(body)
        parse_ipv4_list(body, note: "cins badguy")
      end
    end

    # blocklist.de — reported attackers (keyless).
    class BlocklistDe < Base
      source key: "blocklist_de",
             name: "blocklist.de All",
             url: "https://list.blocklist.de/lists/all.txt",
             kind: :ip,
             category: :scanner,
             weight: 20,
             group: "Scanner & Edge Blocklists",
             format: :txt,
             ioc_types: %i[ip],
             frequency: "Hourly"

      def parse(body)
        parse_ipv4_list(body, note: "blocklist.de")
      end
    end

    # Tor exit nodes — anonymizer, not malicious by itself.
    class TorExit < Base
      source key: "tor_exit",
             name: "Tor Exit Nodes",
             url: "https://check.torproject.org/torbulkexitlist",
             kind: :ip,
             category: :anonymizer,
             weight: 12,
             group: "Scanner & Edge Blocklists",
             format: :txt,
             ioc_types: %i[ip],
             frequency: "Hourly"

      def parse(body)
        parse_ipv4_list(body, note: "tor exit")
      end
    end
  end
end
