# frozen_string_literal: true

require "optparse"

module Spectre
  module Commands
    # `spectre db` — inspect and maintain the local cache.
    class Db < Base
      def run(argv)
        action = argv.shift || "stats"
        case action
        when "stats"  then stats
        when "feeds"  then feeds
        when "reset"  then reset(argv)
        when "path"   then say(config.db_path)
        else
          error!("unknown db action #{action.inspect} (stats|feeds|reset|path)")
        end
      ensure
        @workspace&.close
      end

      private

      def stats
        s = workspace.stats
        size = File.file?(config.db_path) ? File.size(config.db_path) : 0

        iocs_detail = "#{s[:iocs]} (#{s[:ioc_hits]} hits)"
        if s[:iocs_by_type] && !s[:iocs_by_type].empty?
          breakdown = s[:iocs_by_type].map { |k, v| "#{k}:#{v}" }.join(", ")
          iocs_detail = "#{iocs_detail} [#{breakdown}]"
        end

        pairs = [
          ["database", s[:db_path]],
          ["schema v", s[:schema_version]],
          ["feeds", "#{s[:feeds]} (#{s[:custom_feeds]} custom)"],
          ["indicators", s[:indicators]],
          ["hits", s[:hits]],
          ["iocs", iocs_detail],
          ["allowlist", s[:allowlist]],
          ["cases", s[:cases]],
          ["watchlist", s[:watchlist]],
          ["history", "#{s[:triage_history]} triage snapshot(s)"],
          ["enrichment", "#{s[:enrichment]} cached IP(s)"],
          ["ATT&CK", "#{s[:attack_techniques]} techniques / #{s[:attack_groups]} groups"],
          ["size", ui.format_bytes(size)]
        ]

        say("")
        say(ui.panel(ui.kv(pairs, indent: 0, label_width: 10),
                     title: theme.paint("LOCAL CACHE STATS", :brand),
                     border_style: :accent))

        if s[:indicators].zero?
          say("")
          say(ui.hint("Cache is empty — run `spectre sync --all` to download keyless threat feeds."))
        end
        say("")
        0
      end

      def feeds
        rows = workspace.feeds.all
        if rows.empty?
          say("")
          ui.callout("No feeds synced yet — run `spectre sync --all` to populate the cache.",
                     title: "Empty Feed Registry", style: :info).each { |l| say(l) }
          say("")
          return 0
        end

        say("")
        say(ui.section("Synced Feeds (#{rows.size})"))
        say("")

        table_rows = rows.map do |f|
          status_kind = case f.last_status
                        when "ok"    then :ok
                        when "error" then :error
                        else              :muted
                        end
          [
            theme.paint(f.source_key, :bold_white),
            ui.status_badge(f.last_status || "-", status_kind),
            ui.format_number(f.last_count),
            theme.paint(f.last_sync_at || "-", :muted),
            f.last_error ? theme.paint(f.last_error, :red) : theme.paint("-", :muted)
          ]
        end

        ui.table(
          ["SOURCE", "STATUS", "COUNT", "LAST SYNC", "ERROR"],
          table_rows,
          align: %i[left left right left left]
        ).each { |l| say(l) }
        say("")
        0
      end

      def reset(argv)
        confirm = argv.delete("--yes")
        unless confirm
          error!("refusing to wipe #{config.db_path} without --yes")
        end

        @workspace&.close
        FileUtils.rm_f(config.db_path)
        FileUtils.rm_f("#{config.db_path}-wal")
        FileUtils.rm_f("#{config.db_path}-shm")
        say("  #{ui.status_badge('removed', :ok)} #{config.db_path}")
        0
      end

      def format_number(n)
        n.to_s.reverse.gsub(/(\d{3})(?=\d)/, '\1,').reverse
      end

      def human_size(bytes)
        units = %w[B KiB MiB GiB]
        value = bytes.to_f
        unit = units.shift
        while value >= 1024 && units.any?
          value /= 1024
          unit = units.shift
        end
        unit == "B" ? "#{value.to_i} #{unit}" : format("%.1f #{unit}", value)
      end
    end
  end
end
