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
          say("  #{painter.call(UI::WARN, :yellow)} ATT&CK knowledge base is empty")
          say("    #{painter.call(UI::ARROW, :cyan)} run `spectre sync --source mitre_attack`")
          return 0
        end

        rows = [
          ["techniques", format_number(s[:techniques])],
          ["groups", format_number(s[:groups])],
          ["mappings", format_number(s[:mappings])],
          ["references", format_number(s[:references])]
        ]
        say("")
        say("  #{rule('MITRE ATT&CK')}")
        say("")
        UI.kv(rows, painter: painter).each { |line| say("    #{line}") }
        say("")
        0
      end

      def search(argv)
        query = argv.join(" ").strip
        error!("usage: spectre attack search <query>") if query.empty?

        result = workspace.attack.search(query)
        if result[:techniques].empty? && result[:groups].empty?
          say("  #{painter.call(UI::RING, :bright_black)} no match for #{painter.call(query.inspect, :bold)}")
          return 0
        end

        unless result[:techniques].empty?
          say("")
          say("  #{rule("Techniques (#{result[:techniques].size})")}")
          say("")
          result[:techniques].each do |t|
            cves = t["cves"] && !t["cves"].empty? ? painter.call(" [#{t['cves']}]", :red) : ""
            say("    #{painter.call(short_id(t['id']), :bright_black)}  " \
                "#{t['name']}  #{painter.call("(#{t['tactic'] || '-'})", :cyan)}#{cves}")
          end
        end

        unless result[:groups].empty?
          say("")
          say("  #{rule("Groups (#{result[:groups].size})")}")
          say("")
          result[:groups].each do |g|
            say("    #{painter.call(short_id(g['id']), :bright_black)}  #{g['name']}")
          end
        end
        say("")
        0
      end

      def show(argv)
        id = argv.shift
        error!("usage: spectre attack show <technique-id>") unless id

        t = workspace.attack.technique(id)
        error!("technique #{id.inspect} not found in the local cache") unless t

        rows = [
          ["id", t["id"]],
          ["name", t["name"]],
          ["tactic", t["tactic"]],
          ["platform", t["platform"]],
          ["subtechnique", (t["is_subtechnique"] == 1).to_s],
          ["url", t["url"]]
        ]
        groups = workspace.attack.groups_for_technique(t["id"])
        rows << ["used by", groups.map { |g| g["name"] }.join(", ")] unless groups.empty?

        say("")
        say("  #{rule(t["name"].to_s)}")
        say("")
        UI.kv(rows, painter: painter).each { |line| say("    #{line}") }
        description = t["description"].to_s.strip
        unless description.empty?
          say("")
          say(wrap(description, 68))
        end
        say("")
        0
      end

      def group(argv)
        id = argv.shift
        error!("usage: spectre attack group <group-id>") unless id

        g = workspace.attack.group(id)
        error!("group #{id.inspect} not found in the local cache") unless g

        techniques = workspace.attack.techniques_for_group(g["id"])
        say("")
        say("  #{rule(g['name'].to_s)}")
        say("    #{painter.call(g['id'], :bright_black)}")
        say("")
        say("    #{painter.call("techniques (#{techniques.size})", :bold)}")
        techniques.each do |t|
          say("      #{painter.call(short_id(t['id']), :bright_black)}  #{t['name']}")
        end
        say("")
        0
      end

      def short_id(id)
        id.to_s.split("--").last.to_s[0, 12]
      end

      def format_number(n)
        n.to_s.reverse.gsub(/(\d{3})(?=\d)/, '\1,').reverse
      end

      def wrap(text, width)
        text.gsub(/\s+/, " ").scan(/.{1,#{width}}(?:\s|$)/).map { |l| "    #{l.strip}" }.join("\n")
      end
    end
  end
end
