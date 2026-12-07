# frozen_string_literal: true

module Spectre
  module Sources
    # All available keyless sources, indexed by their stable key.
    class Registry
      # Unknown source keys are a usage mistake, not a runtime failure.
      class UnknownSource < Spectre::UsageError; end

      def self.all
        @all ||= [
          Feodo,
          EmergingThreats,
          CINS,
          BlocklistDe,
          TorExit,
          SpamhausDrop,
          SpamhausDropV6,
          IPsum,
          FireholLevel1,
          MITREAttack
        ].freeze
      end

      def self.keys
        all.map(&:key)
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
