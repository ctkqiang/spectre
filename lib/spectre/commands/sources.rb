# frozen_string_literal: true

module Spectre
  module Commands
    # `spectre sources` — what can be synced, and when it last was.
    class Sources < Base
      def run(_argv)
        say("")
        say(ui.section("Threat Intelligence Sources"))
        say("")

        rows = ::Spectre::Sources::Registry.all.map do |source|
          feed = workspace.feeds.find(source.key)
          kind_style = source.kind == :stix ? :magenta : :cyan
          sync_cell = if feed&.last_sync_at
                        ui.status_badge(feed.last_sync_at, feed.last_status == "error" ? :error : :ok)
                      else
                        ui.status_badge("never", :muted)
                      end
          weight_cell = source.weight.positive? ? theme.paint("+#{source.weight}", :yellow) : theme.paint("-", :muted)

          [
            theme.paint(source.key, :bold_white),
            theme.paint(source.kind.to_s, kind_style),
            weight_cell,
            sync_cell,
            theme.paint(source.url, :muted)
          ]
        end

        ui.table(
          ["KEY", "KIND", "WEIGHT", "LAST SYNC", "URL"],
          rows,
          align: %i[left left right left left]
        ).each { |l| say(l) }

        say("")
        say(ui.hint("Run `spectre sync --all` to sync all indicator feeds (add `--with-kb` for MITRE ATT&CK)."))
        say("")
        0
      ensure
        @workspace&.close
      end
    end
  end
end
