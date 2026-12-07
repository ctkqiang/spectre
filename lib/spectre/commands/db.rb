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
        say("  database   : #{s[:db_path]}")
        say("  schema v   : #{s[:schema_version]}")
        say("  feeds      : #{s[:feeds]}")
        say("  indicators : #{s[:indicators]}")
        say("  hits       : #{s[:hits]}")
        say("  enrichment : #{s[:enrichment]} cached IP(s)")
        say("  ATT&CK     : #{s[:attack_techniques]} techniques / #{s[:attack_groups]} groups")
        size = File.file?(config.db_path) ? File.size(config.db_path) : 0
        say("  size       : #{format('%.1f', size / 1024.0)} KiB")
        0
      end

      def feeds
        rows = workspace.feeds.all
        if rows.empty?
          say("  no feeds synced yet (run `spectre sync`)")
          return
        end

        say(format("  %-16s %-10s %-8s %-20s %s", "SOURCE", "STATUS", "COUNT", "LAST SYNC", "ERROR"))
        rows.each do |f|
          say(format("  %-16s %-10s %-8d %-20s %s",
                     f.source_key, f.last_status || "-", f.last_count,
                     f.last_sync_at || "-", f.last_error || "-"))
        end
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
        say("  removed #{config.db_path}")
        0
      end
    end
  end
end
