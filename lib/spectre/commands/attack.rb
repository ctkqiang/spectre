# frozen_string_literal: true

require "optparse"

module Spectre
  module Commands
    # `spectre attack` — query the locally cached MITRE ATT&CK knowledge base.
    class Attack < Base
      def run(argv)
        action = argv.shift || "stats"
        case action
        when "stats"  then stats
        when "search" then search(argv)
        when "show"   then show(argv)
        when "group"  then group(argv)
        else
          error!("unknown attack action #{action.inspect} (stats|search|show|group)")
        end
      ensure
        @workspace&.close
      end

      private

      def stats
        s = workspace.attack.stats
        if s[:techniques].zero?
          say("  ATT&CK knowledge base is empty — run `spectre sync --source mitre_attack`")
          return 0
        end

        say("  techniques : #{s[:techniques]}")
        say("  groups     : #{s[:groups]}")
        say("  mappings   : #{s[:mappings]}")
        say("  references : #{s[:references]}")
        0
      end

      def search(argv)
        query = argv.join(" ").strip
        error!("usage: spectre attack search <query>") if query.empty?

        result = workspace.attack.search(query)
        if result[:techniques].empty? && result[:groups].empty?
          say("  no match for #{query.inspect}")
          return 0
        end

        unless result[:techniques].empty?
          say("  Techniques")
          result[:techniques].each do |t|
            cves = t["cves"] && !t["cves"].empty? ? " [#{t['cves']}]" : ""
            say(format("    %-12s %-45s (%s)%s", short_id(t["id"]), t["name"], t["tactic"] || "-", cves))
          end
        end

        unless result[:groups].empty?
          say("  Groups")
          result[:groups].each do |g|
            say(format("    %-12s %s", short_id(g["id"]), g["name"]))
          end
        end
        0
      end

      def show(argv)
        id = argv.shift
        error!("usage: spectre attack show <technique-id>") unless id

        t = workspace.attack.technique(id)
        error!("technique #{id.inspect} not found in the local cache") unless t

        say("  id          : #{t['id']}")
        say("  name        : #{t['name']}")
        say("  tactic      : #{t['tactic']}")
        say("  platform    : #{t['platform']}")
        say("  subtechnique: #{t['is_subtechnique'] == 1}")
        say("  url         : #{t['url']}")
        groups = workspace.attack.groups_for_technique(t["id"])
        unless groups.empty?
          say("  used by     : #{groups.map { |g| g['name'] }.join(', ')}")
        end
        say("")
        say(wrap(t["description"].to_s, 66))
        0
      end

      def group(argv)
        id = argv.shift
        error!("usage: spectre attack group <group-id>") unless id

        g = workspace.attack.group(id)
        error!("group #{id.inspect} not found in the local cache") unless g

        techniques = workspace.attack.techniques_for_group(g["id"])
        say("  #{g['name']} (#{g['id']})")
        say("  techniques (#{techniques.size})")
        techniques.each do |t|
          say(format("    %-12s %s", short_id(t["id"]), t["name"]))
        end
        0
      end

      def short_id(id)
        id.to_s.split("--").last.to_s[0, 12]
      end

      def wrap(text, width)
        text.gsub(/\s+/, " ").scan(/.{1,#{width}}(?:\s|$)/).map { |l| "  #{l.strip}" }.join("\n")
      end
    end
  end
end
