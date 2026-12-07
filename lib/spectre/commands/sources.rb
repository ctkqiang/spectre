# frozen_string_literal: true

module Spectre
  module Commands
    # `spectre sources` — what can be synced, and when it last was.
    class Sources < Base
      def run(_argv)
        say("")
        say("  #{rule('Data sources')}")
        say("")

        rows = ::Spectre::Sources::Registry.all.map do |source|
          feed = workspace.feeds.find(source.key)
          synced = !feed&.last_sync_at.nil?
          status = synced ? painter.call(UI::DOT, :green) : painter.call(UI::RING, :bright_black)
          [status, source.key, source.kind.to_s, source.weight.to_s,
           synced ? feed.last_sync_at.to_s : painter.call("never", :bright_black),
           UI.truncate(source.url, url_budget)]
        end

        UI.table(["", "KEY", "KIND", "WEIGHT", "LAST SYNC", "URL"], rows,
                 painter: painter,
                 aligns: %i[left left left right left left]).each { |line| say("  #{line}") }

        say("")
        say("  #{painter.call(UI::ARROW, :cyan)} sync all indicator feeds: spectre sync --all")
        0
      ensure
        @workspace&.close
      end

      private

      # Fixed columns (status, key, kind, weight, last sync) plus their
      # separators and the 2-space indent leave this much for the URL.
      def url_budget
        [UI.width(stdout) - 60, 24].max
      end
    end
  end
end
