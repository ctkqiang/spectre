# frozen_string_literal: true

require "json"
require "optparse"

module Spectre
  module Commands
    # `spectre catalog [search <query>|list]` — search the synced open-source
    # threat intel feed directories (Bert-JanP & kraloveckey).
    class Catalog < Base
      def run(argv)
        return 0 if parse_options(argv) == :help

        action = argv.shift || "list"
        rows = case action.downcase
               when "list"
                 workspace.iocs.list_by_type(:feed_catalog, limit: @limit)
               when "search"
                 query = argv.join(" ").strip
                 error!("missing query. Usage: spectre catalog search <term>") if query.empty?
                 workspace.iocs.search(query, type: :feed_catalog, limit: @limit)
               else
                 workspace.iocs.search(([action] + argv).join(" "), type: :feed_catalog, limit: @limit)
               end

        if @format == "json"
          stdout.print(JSON.pretty_generate(count: rows.size, feeds: rows) + "\n")
          return 0
        end

        say("")
        say(ui.section("Threat Intel Feed Directory (#{rows.size})"))
        say("")
        if rows.empty?
          say("  #{theme.paint('No matching catalog entries (run `spectre sync --source bertjanp_feeds,kraloveckey_feeds`).', :muted)}")
          say("")
          return 0
        end

        table_rows = rows.map do |r|
          [
            theme.paint(r["feed_key"], :cyan),
            r["note"].to_s,
            theme.paint(r["indicator"], :muted)
          ]
        end
        ui.table(%w[DIRECTORY DESCRIPTION URL], table_rows, indent: 2).each { |l| say(l) }
        say("")
        0
      ensure
        @workspace&.close
      end

      private

      def parse_options(argv)
        help_shown = false
        @limit = 50
        @format = "text"

        parser = OptionParser.new do |o|
          o.banner = "Usage: spectre catalog [list|search <term>] [options]"
          o.on("--limit N", Integer, "Max results (default 50)") { |v| @limit = v }
          o.on("--format FORMAT", %w[text json], "Output format: text or json") { |v| @format = v }
          o.on("-h", "--help", "Show this help") do
            say(o)
            help_shown = true
          end
        end

        parser.parse!(argv)
        help_shown ? :help : :ok
      end
    end
  end
end
