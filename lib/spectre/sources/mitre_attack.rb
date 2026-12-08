# frozen_string_literal: true

require "json"

module Spectre
  module Sources
    # MITRE ATT&CK Enterprise knowledge base (STIX 2.1 bundle, keyless).
    #
    # This is not an indicator feed: sync ingests it into the attack_* tables
    # so that triage reports can name the technique / group behind an IP.
    class MITREAttack < Base
      source key: "mitre_attack",
             name: "MITRE ATT&CK Enterprise",
             url: "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json",
             kind: :stix,
             category: :knowledge,
             weight: 0,
             group: "Knowledge Base",
             format: :stix,
             ioc_types: %i[stix],
             frequency: "Quarterly"

      TECHNIQUE  = "attack-pattern".freeze
      GROUP      = "intrusion-set".freeze
      RELATION   = "relationship".freeze
      TACTICS_PHASE = "kill_chain_phases".freeze

      # @return [Hash] :techniques, :groups, :links, :refs
      def parse(body)
        bundle = JSON.parse(body)
        objects = bundle.fetch("objects")
        techniques = []
        groups = []
        links = []
        refs = []
        seen = {}

        objects.each do |obj|
          case obj["type"]
          when TECHNIQUE
            id = obj["id"]
            seen[id] = obj["name"]
            techniques << {
              id: id,
              name: obj["name"],
              tactic: tactic_of(obj),
              platform: Array(obj["x_mitre_platforms"]).join(","),
              subtechnique: obj["x_mitre_is_subtechnique"],
              description: obj["description"],
              url: url_of(obj),
              revoked: obj["revoked"]
            }
            refs.concat(references_for(obj))
          when GROUP
            id = obj["id"]
            seen[id] = obj["name"]
            groups << {
              id: id,
              name: obj["name"],
              aliases: Array(obj["aliases"]).join(" | "),
              description: obj["description"],
              url: url_of(obj)
            }
            refs.concat(references_for(obj))
          when RELATION
            next unless obj["relationship_type"] == "uses"

            source_ref = obj["source_ref"].to_s
            target_ref = obj["target_ref"].to_s
            next unless source_ref.start_with?("intrusion-set--")
            next unless target_ref.start_with?("attack-pattern--")

            links << { group_id: source_ref, technique_id: target_ref }
          end
        end

        { techniques: techniques, groups: groups, links: links, refs: refs}
      end

      private

      def tactic_of(obj)
        phases = obj.fetch(TACTICS_PHASE, [])
        phases.map { |p| p["phase_name"] }.compact.uniq.join(", ")
      end

      def url_of(obj)
        ref = Array(obj["external_references"]).find { |r| r["url"] }
        ref && ref["url"]
      end

      def references_for(obj)
        Array(obj["external_references"]).filter_map do |ref|
          next if ref["source_name"] == "mitre-attack" && ref["url"].to_s.empty?

          {
            object_id: obj["id"],
            source: ref["source_name"].to_s.split(".").first.to_s.downcase,
            external_id: ref["external_id"].to_s,
            url: ref["url"]
          }
        end
      end
    end
  end
end
