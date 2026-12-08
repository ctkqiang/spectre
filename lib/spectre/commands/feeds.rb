# frozen_string_literal: true

require "json"
require "optparse"

module Spectre
  module Commands
    # `spectre feeds add|remove|list|import` — manage custom/private threat feeds
    # (local TXT/CSV/JSON/STIX/MISP files or private HTTP URLs).
    class Feeds < Base
      def run(argv)
        return 0 if parse_options(argv) == :help

        action = argv.shift || "list"
        case action.downcase
        when "list"
          list_custom
        when "add"
          add_custom(argv)
        when "import"
          import_local(argv)
        when "remove", "rm", "delete"
          key = argv.shift
          error!("missing feed key. Usage: spectre feeds remove <key>") unless key
          workspace.custom_feeds.remove(key)
          say("  #{ui.status_badge('removed', :ok)} custom feed #{key}")
          0
        else
          error!("unknown feeds action #{action.inspect} (add|import|list|remove)")
        end
      ensure
        @workspace&.close
      end

      private

      def parse_options(argv)
        help_shown = false
        @format = "txt"
        @ioc_type = "auto"
        @category = "hostile"
        @weight = 35
        @output_format = "text"

        parser = OptionParser.new do |o|
          o.banner = "Usage: spectre feeds <add|import|list|remove> [options]"
          o.on("--name NAME", "Display name for the feed") { |v| @name = v }
          o.on("--format FMT", %w[txt csv json stix misp], "Feed file format (default txt)") { |v| @format = v }
          o.on("--ioc-type TYPE", "Indicator type: auto, ip, cidr, domain, url, sha256, md5, ja3, cve") { |v| @ioc_type = v }
          o.on("--category CAT", "Category: hostile, c2, phishing, malware, scanner, vuln") { |v| @category = v }
          o.on("--weight N", Integer, "Scoring weight 1-100 (default 35)") { |v| @weight = v }
          o.on("--json", "Output JSON for list") { @output_format = "json" }
          o.on("-h", "--help", "Show this help") do
            say(o)
            help_shown = true
          end
        end

        parser.parse!(argv)
        help_shown ? :help : :ok
      end

      def add_custom(argv)
        key = argv.shift
        location = argv.shift
        error!("usage: spectre feeds add <key> <url-or-path> [--format txt|csv|json|stix|misp] [--weight 35]") unless key && location

        row = workspace.custom_feeds.add(
          source_key: key,
          name: @name || "Custom: #{key}",
          location: location,
          format: @format,
          ioc_type: @ioc_type,
          category: @category,
          weight: @weight
        )
        say("  #{ui.status_badge('registered', :ok)} #{row['source_key']} (#{row['format']}/#{row['ioc_type']}, weight +#{row['weight']}) -> #{row['location']}")
        0
      end

      def import_local(argv)
        key = argv.shift
        path = argv.shift
        error!("usage: spectre feeds import <key> <file-path> [--format txt|csv|json|stix|misp] [--weight 35]") unless key && path
        error!("file not found: #{path}") unless File.file?(path)

        row = workspace.custom_feeds.add(
          source_key: key,
          name: @name || "Custom: #{key}",
          location: File.expand_path(path),
          format: @format,
          ioc_type: @ioc_type,
          category: @category,
          weight: @weight
        )
        source = ::Spectre::Sources::CustomSource.new(row)
        entries = source.parse(File.read(path))
        error!("parsed 0 indicators from #{path}") if entries.empty?

        feed = workspace.feeds.register(source)
        ip_entries, ioc_entries = entries.partition { |e| %i[ip cidr].include?(e.type.to_sym) }
        ip_count  = ip_entries.any? ? workspace.indicators.replace_for_feed(feed.id, ip_entries) : 0
        ioc_count = ioc_entries.any? ? workspace.iocs.replace_for_feed(feed.id, ioc_entries) : 0
        total = ip_count + ioc_count
        workspace.feeds.record_success(source.key, count: total)

        say("  #{ui.status_badge('imported', :ok)} #{source.key}: #{total} indicator(s) (#{ip_count} IP, #{ioc_count} IOC)")
        0
      end

      def list_custom
        rows = workspace.custom_feeds.all
        if @output_format == "json"
          stdout.print(JSON.pretty_generate(count: rows.size, feeds: rows) + "\n")
          return 0
        end

        say("")
        say(ui.section("Custom / Private Feeds (#{rows.size})"))
        say("")
        if rows.empty?
          say("  #{theme.paint('No custom feeds registered. Use `spectre feeds import <key> <file>` or `spectre feeds add <key> <url>`.', :muted)}")
          say("")
          return 0
        end

        table_rows = rows.map do |r|
          [
            theme.paint(r["source_key"], :bold_white),
            r["format"].upcase,
            r["ioc_type"],
            "+#{r['weight']}",
            theme.paint(r["location"], :muted)
          ]
        end
        ui.table(%w[KEY FORMAT TYPE WEIGHT LOCATION], table_rows, indent: 2).each { |l| say(l) }
        say("")
        0
      end
    end
  end
end
