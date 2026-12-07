# frozen_string_literal: true

module Spectre
  module Commands
    # `spectre sources` — what can be synced, and when it last was.
    class Sources < Base
      def run(_argv)
        say(format("  %-18s %-7s %-6s %-19s %s", "KEY", "KIND", "WEIGHT", "LAST SYNC", "URL"))
        ::Spectre::Sources::Registry.all.each do |source|
          feed = workspace.feeds.find(source.key)
          say(format("  %-18s %-7s %-6d %-19s %s",
                     source.key, source.kind, source.weight,
                     feed&.last_sync_at || "never", source.url))
        end
        say("")
        say("  sync all indicator feeds: spectre sync --all")
        0
      ensure
        @workspace&.close
      end
    end
  end
end
