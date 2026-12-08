# frozen_string_literal: true

module Spectre
  module Commands
    # `spectre sources` — what can be synced, and when it last was.
    class Sources < Base
      def run(_argv)
        say("")
        say(ui.section("Threat Intelligence Sources (#{::Spectre::Sources::Registry.all.size})"))
        say("")

        ::Spectre::Sources::Registry.all.group_by(&:group).each do |group_name, sources|
          say("  #{theme.paint(group_name, :bold_cyan)}")
          rows = sources.map do |source|
            feed = workspace.feeds.find(source.key)
            fmt_style = source.kind == :stix ? :magenta : :cyan
            sync_cell = if feed&.last_sync_at
                          ui.status_badge(feed.last_sync_at, feed.last_status == "error" ? :error : :ok)
                        else
                          ui.status_badge("never", :muted)
                        end
            weight_cell = source.weight.positive? ? theme.paint("+#{source.weight}", :yellow) : theme.paint("-", :muted)

            [
              theme.paint(source.key, :bold_white),
              theme.paint(source.format.to_s.upcase, fmt_style),
              source.ioc_types.map(&:to_s).join(", "),
              theme.paint(source.frequency.to_s, :muted),
              weight_cell,
              sync_cell,
              theme.paint(source.url, :muted)
            ]
          end

          ui.table(
            ["KEY", "FORMAT", "IOC TYPES", "FREQ", "WEIGHT", "LAST SYNC", "URL"],
            rows,
            align: %i[left left left left right left left],
            indent: 4
          ).each { |l| say(l) }
          say("")
        end

        say(ui.hint("Run `spectre sync --all` to sync all indicator/IOC feeds (add `--with-kb` for MITRE ATT&CK)."))
        say("")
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
