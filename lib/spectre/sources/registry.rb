# frozen_string_literal: true

module Spectre
  module Sources
    # All available keyless sources, indexed by their stable key.
    class Registry
      # Unknown source keys are a usage mistake, not a runtime failure.
      class UnknownSource < Spectre::UsageError; end

      def self.all
        @all ||= [
          # Multi-Type Aggregators
          IPsum,
          TweetFeed24h,
          TweetFeed7d,
          TweetFeed30d,
          MalwareBazaarRecent,
          ThreatFoxRecent,
          SslblIp,
          SslblJa3,
          ThreatClusterCombined,
          ThreatClusterDomains,
          ThreatClusterIps,
          ThreatClusterHashes,
          ThreatClawMisp,

          # C2 & Botnet Infrastructure
          Feodo,
          C2IntelDomains,
          C2Intel30d,
          ThreatViewCobaltStrike,
          ThreatViewIps,
          ThreatViewDomains,

          # Phishing & Malicious URLs
          OpenPhish,
          UrlAbuseMalware,
          UrlAbusePhishing,
          UrlAbuseFull,

          # Scanner & Edge Blocklists
          EmergingThreats,
          CINS,
          BlocklistDe,
          TorExit,
          SpamhausDrop,
          SpamhausDropV6,
          FireholLevel1,
          CarpathianIps,
          CarpathianPaths,
          CisaKev,

          # Master Feed Directories
          BertJanpFeeds,
          KraloveckeyFeeds,

          # Knowledge Base
          MITREAttack
        ].freeze
      end

      def self.keys
        all.map(&:key)
      end

      def self.groups
        all.map(&:group).uniq
      end

      def self.by_group(group)
        needle = group.to_s.strip.downcase
        matches = all.select { |s| s.group.downcase == needle || s.group.downcase.include?(needle) }
        return matches unless matches.empty?

        raise UnknownSource, "unknown group #{group.inspect} (available: #{groups.join(', ')})"
      end

      def self.find(key)
        all.find { |s| s.key == key.to_s } ||
          raise(UnknownSource, "unknown source #{key.inspect} (available: #{keys.join(', ')})")
      end

      def self.indicators
        all.reject { |s| s.kind == :stix }
      end

      def self.knowledge_bases
        all.select { |s| s.kind == :stix }
      end

      def self.build(key)
        find(key).new
      end
    end
  end
end
