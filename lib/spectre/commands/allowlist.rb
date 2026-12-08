# frozen_string_literal: true

require "json"
require "optparse"

module Spectre
  module Commands
    # `spectre allowlist add|remove|list|check` — suppress known-good corporate
    # IPs, CIDRs, domains, URLs, or hashes during triage.
    class Allowlist < Base
      def run(argv)
        return 0 if parse_options(argv) == :help

        action = argv.shift || "list"
        case action.downcase
        when "list"
          list_entries
        when "add"
          val = argv.shift
          error!("missing value. Usage: spectre allowlist add <ip|cidr|domain|hash> [--reason TEXT]") unless val
          row = workspace.allowlist.add(val, type: @type, reason: @reason, added_by: @added_by)
          say("  #{ui.status_badge('added', :ok)} [#{row['ioc_type']}] #{row['value']}#{row['reason'] ? " (#{row['reason']})" : ''}")
          0
        when "remove", "rm", "delete"
          val = argv.shift
          error!("missing value. Usage: spectre allowlist remove <value>") unless val
          workspace.allowlist.remove(val, type: @type)
          say("  #{ui.status_badge('removed', :ok)} #{val}")
          0
        when "check"
          val = argv.shift
          error!("missing value. Usage: spectre allowlist check <value>") unless val
          hit = workspace.allowlist.match(val, type: @type)
          if @format == "json"
            stdout.print(JSON.pretty_generate(value: val, allowlisted: !hit.nil?, match: hit) + "\n")
          elsif hit
            say("  #{ui.status_badge('allowlisted', :ok)} #{val} matched [#{hit['ioc_type']}] #{hit['value']} (#{hit['reason'] || '-'})")
          else
            say("  #{ui.status_badge('not listed', :muted)} #{val}")
          end
          0
        else
          error!("unknown allowlist action #{action.inspect} (add|remove|list|check)")
        end
      ensure
        @workspace&.close
      end

      private

      def parse_options(argv)
        help_shown = false
        @format = "text"

        parser = OptionParser.new do |o|
          o.banner = "Usage: spectre allowlist <add|remove|list|check> [value] [options]"
          o.on("--type TYPE", "Explicit IOC type (ip, cidr, domain, url, sha256, md5)") { |v| @type = v }
          o.on("--reason TEXT", "Reason for allowlisting") { |v| @reason = v }
          o.on("--by AUTHOR", "Analyst name") { |v| @added_by = v }
          o.on("--format FORMAT", %w[text json], "Output format: text or json") { |v| @format = v }
          o.on("-h", "--help", "Show this help") do
            say(o)
            help_shown = true
          end
        end

        parser.parse!(argv)
        help_shown ? :help : :ok
      end

      def list_entries
        rows = workspace.allowlist.all
        if @format == "json"
          stdout.print(JSON.pretty_generate(count: rows.size, entries: rows) + "\n")
          return 0
        end

        say("")
        say(ui.section("Allowlist (#{rows.size})"))
        say("")
        if rows.empty?
          say("  #{theme.paint('Allowlist is empty. Use `spectre allowlist add <ip|cidr|domain> --reason "..."`.', :muted)}")
          say("")
          return 0
        end

        table_rows = rows.map do |r|
          [
            theme.paint(r["ioc_type"].upcase, :cyan),
            theme.paint(r["value"], :bold_white),
            r["reason"] || "-",
            theme.paint(r["created_at"].to_s, :muted)
          ]
        end
        ui.table(%w[TYPE VALUE REASON ADDED], table_rows, indent: 2).each { |l| say(l) }
        say("")
        0
      end
    end
  end
end
