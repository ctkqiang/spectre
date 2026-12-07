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

        rows = [
          ["path", config.db_path],
          ["schema", "v#{s[:schema_version]}"],
          ["feeds", s[:feeds].to_s],
          ["indicators", format_number(s[:indicators])],
          ["hits", format_number(s[:hits])],
          ["enrichment", "#{s[:enrichment]} cached IP(s)"],
          ["att&ck", "#{s[:attack_techniques]} techniques / #{s[:attack_groups]} groups"],
          ["size", human_size(size)]
        ]

        say("")
        say("  #{rule('Local cache')}")
        say("")
        UI.kv(rows, painter: painter).each { |line| say("    #{line}") }
        say("")
        0
      end

      def feeds
        rows = workspace.feeds.all
        if rows.empty?
          say("  #{painter.call(UI::WARN, :yellow)} no feeds synced yet (run `spectre sync`)")
          return 0
        end

        say("")
        say("  #{rule('Feed status')}")
        say("")
        table_rows = rows.map do |f|
          status = case f.last_status
                   when "ok"    then painter.call(UI::OK, :green)
                   when "error" then painter.call(UI::FAIL, :red)
                   else painter.call(f.last_status || "-", :bright_black)
                   end
          [f.source_key, status, format_number(f.last_count),
           f.last_sync_at || "-", f.last_error || "-"]
        end
        UI.table(["SOURCE", "STATUS", "COUNT", "LAST SYNC", "ERROR"], table_rows,
                 painter: painter,
                 aligns: %i[left left right left left]).each { |line| say("  #{line}") }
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
        say("  #{painter.call(UI::OK, :green)} removed #{config.db_path}")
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
