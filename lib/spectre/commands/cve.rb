# frozen_string_literal: true

require "json"
require "optparse"

module Spectre
  module Commands
    # `spectre cve <CVE-ID|search|list>` — offline CISA KEV & CVE explorer.
    class Cve < Base
      def run(argv)
        return 0 if parse_options(argv) == :help

        action = argv.shift
        error!("usage: spectre cve <CVE-YYYY-NNNN|search <term>|list> [--ransomware]") if action.nil?

        case action.downcase
        when "list"
          list_cves
        when "search"
          query = argv.join(" ").strip
          error!("missing search query. Usage: spectre cve search <vendor|product|term>") if query.empty?
          search_cves(query)
        else
          if action.match?(/\ACVE-\d{4}-\d{4,}\z/i)
            show_cve(action.upcase)
          else
            search_cves(([action] + argv).join(" "))
          end
        end
      ensure
        @workspace&.close
      end

      private

      def parse_options(argv)
        help_shown = false
        @limit = 50
        @ransomware = false
        @format = "text"

        parser = OptionParser.new do |o|
          o.banner = "Usage: spectre cve <CVE-ID|search <term>|list> [options]"
          o.on("--ransomware", "Only show CVEs with known ransomware campaign use") { @ransomware = true }
          o.on("--vendor NAME", "Filter by vendor/product substring") { |v| @vendor = v }
          o.on("--limit N", Integer, "Maximum rows to display (default 50)") { |v| @limit = v }
          o.on("--format FORMAT", %w[text json], "Output format: text or json") { |v| @format = v }
          o.on("-h", "--help", "Show this help") do
            say(o)
            help_shown = true
          end
        end

        parser.parse!(argv)
        help_shown ? :help : :ok
      end

      def show_cve(cve_id)
        rows = workspace.iocs.find(cve_id, type: :cve)
        attack = workspace.attack.technique("T1190")

        if @format == "json"
          stdout.print(JSON.pretty_generate(cve: cve_id, kev: !rows.empty?, hits: rows, attack: attack) + "\n")
          return 0
        end

        say("")
        if rows.empty?
          ui.callout("#{cve_id} was not found in the local CISA KEV cache (run `spectre sync --source cisa_kev`).",
                     title: cve_id, style: :info).each { |l| say(l) }
          say("")
          return 0
        end

        row = rows.first
        ransomware = row["note"].to_s.include?("[ransomware]")
        lines = [
          "#{theme.paint('CVE        :', :muted)} #{theme.paint(cve_id, :bold_white)}",
          "#{theme.paint('Source     :', :muted)} #{row['feed_name']} (#{row['feed_key']})",
          "#{theme.paint('Ransomware :', :muted)} #{ransomware ? theme.paint('KNOWN CAMPAIGN USE', :bold_red) : theme.paint('Not listed', :muted)}",
          "#{theme.paint('Details    :', :muted)} #{row['note']}"
        ]
        if attack
          lines << "#{theme.paint('ATT&CK     :', :muted)} #{attack['id']} — #{attack['name']} (#{attack['tactic']})"
        end
        say(ui.panel(lines, title: theme.paint("CISA KEV RECORD", :brand),
                            border_style: ransomware ? :red : :yellow))
        say("")
        0
      end

      def list_cves
        filter = @ransomware ? "[ransomware]" : @vendor
        rows = workspace.iocs.list_by_type(:cve, note_contains: filter, limit: @limit)
        rows = rows.select { |r| r["note"].to_s.downcase.include?(@vendor.downcase) } if @ransomware && @vendor
        render_table("CISA KEV Catalog", rows)
      end

      def search_cves(query)
        rows = workspace.iocs.search(query, type: :cve, limit: @limit)
        rows = rows.select { |r| r["note"].to_s.include?("[ransomware]") } if @ransomware
        render_table("CVE Search: #{query}", rows)
      end

      def render_table(title, rows)
        if @format == "json"
          stdout.print(JSON.pretty_generate(count: rows.size, results: rows) + "\n")
          return 0
        end

        say("")
        say(ui.section("#{title} (#{rows.size})"))
        say("")
        if rows.empty?
          say("  #{theme.paint('No matching CVE records in local cache.', :muted)}")
          say("")
          return 0
        end

        table_rows = rows.map do |r|
          rw = r["note"].to_s.include?("[ransomware]")
          [
            theme.paint(r["indicator"], :bold_white),
            rw ? theme.paint("RANSOMWARE", :bold_red) : theme.paint("-", :muted),
            r["feed_key"],
            r["note"].to_s
          ]
        end
        ui.table(%w[CVE FLAG SOURCE SUMMARY], table_rows, indent: 2).each { |l| say(l) }
        say("")
        0
      end
    end
  end
end
