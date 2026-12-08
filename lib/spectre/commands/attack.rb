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
          say("")
          ui.callout("ATT&CK knowledge base is empty — run `spectre sync --source mitre_attack` to download it.",
                     title: "MITRE ATT&CK Not Synced", style: :info).each { |l| say(l) }
          say("")
          return 0
        end

        pairs = [
          ["techniques", ui.format_number(s[:techniques])],
          ["groups", ui.format_number(s[:groups])],
          ["mappings", ui.format_number(s[:mappings])],
          ["references", ui.format_number(s[:references])]
        ]

        say("")
        say(ui.panel(ui.kv(pairs, indent: 0, label_width: 10),
                     title: theme.paint("MITRE ATT&CK KNOWLEDGE BASE", :brand),
                     border_style: :magenta))
        say("")
        0
      end

      def search(argv)
        query = argv.join(" ").strip
        error!("usage: spectre attack search <query>") if query.empty?

        result = workspace.attack.search(query)
        if result[:techniques].empty? && result[:groups].empty?
          say("")
          ui.callout("no match for #{query.inspect} in the local ATT&CK cache.",
                     style: :info).each { |l| say(l) }
          say("")
          return 0
        end

        say("")
        unless result[:techniques].empty?
          say(ui.section("Techniques (#{result[:techniques].size})"))
          say("")
          rows = result[:techniques].map do |t|
            cves = t["cves"] && !t["cves"].empty? ? theme.paint(t["cves"], :yellow) : theme.paint("-", :muted)
            [
              theme.paint(short_id(t["id"]), :bold_cyan),
              theme.paint(t["name"], :bold_white),
              theme.paint(t["tactic"] || "-", :magenta),
              cves
            ]
          end
          ui.table(%w[ID NAME TACTIC CVES], rows).each { |l| say(l) }
          say("")
        end

        unless result[:groups].empty?
          say(ui.section("Threat Groups (#{result[:groups].size})"))
          say("")
          rows = result[:groups].map do |g|
            [theme.paint(short_id(g["id"]), :bold_yellow), theme.paint(g["name"], :bold_white)]
          end
          ui.table(%w[ID GROUP], rows).each { |l| say(l) }
          say("")
        end
        say("")
        0
      end

      def show(argv)
        id = argv.shift
        error!("usage: spectre attack show <technique-id>") unless id

        t = workspace.attack.technique(id)
        error!("technique #{id.inspect} not found in the local cache") unless t

        groups = workspace.attack.groups_for_technique(t["id"])
        pairs = [
          ["id", theme.paint(t["id"], :bold_cyan)],
          ["name", theme.paint(t["name"], :bold_white)],
          ["tactic", theme.paint(t["tactic"], :magenta)],
          ["platform", t["platform"]],
          ["subtechnique", t["is_subtechnique"] == 1 ? "yes" : "no"],
          ["url", theme.paint(t["url"], :underline, :cyan)],
          ["used by", groups.empty? ? nil : groups.map { |g| g["name"] }.join(", ")]
        ]

        say("")
        say(ui.panel(ui.kv(pairs, indent: 0, label_width: 12),
                     title: theme.paint("ATT&CK TECHNIQUE", :brand),
                     border_style: :magenta))
        say("")
        say(ui.section("Description"))
        ui.wrap(t["description"].to_s, indent: 4).each { |l| say(l) }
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
        say(ui.panel(
              [
                "#{theme.paint('Name :', :muted)} #{theme.paint(g['name'], :bold_white)}",
                "#{theme.paint('ID   :', :muted)} #{theme.paint(g['id'], :muted)}",
                "#{theme.paint('Techs:', :muted)} #{techniques.size} mapped technique(s)"
              ],
              title: theme.paint("THREAT GROUP", :brand),
              border_style: :yellow
            ))
        say("")
        unless techniques.empty?
          rows = techniques.map do |t|
            [theme.paint(short_id(t["id"]), :bold_cyan), t["name"]]
          end
          ui.table(%w[ID TECHNIQUE], rows).each { |l| say(l) }
          say("")
        end
        say("")
        0
      end

      def short_id(id)
        id.to_s.split("--").last.to_s[0, 12]
      end
    end
  end
end
