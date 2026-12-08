# frozen_string_literal: true

require "json"
require "optparse"

module Spectre
  module Commands
    # `spectre timeline <target>` — view first_seen/last_seen feed history
    # and triage verdict/score diffs over time for an indicator.
    class Timeline < Base
      def run(argv)
        return 0 if parse_options(argv) == :help

        target = argv.shift
        error!("usage: spectre timeline <target>") unless target

        history = workspace.history.for_value(target, limit: @limit)
        feed_obs = collect_feed_observations(target)
        diffs = compute_diffs(history)

        report = {
          target: target,
          feed_observations: feed_obs,
          triage_snapshots: history,
          transitions: diffs
        }

        if @format == "json"
          stdout.print(JSON.pretty_generate(report) + "\n")
          return 0
        end

        render_text(report)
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
          o.banner = "Usage: spectre timeline <target> [options]"
          o.on("--limit N", Integer, "Max triage snapshots to display (default 50)") { |v| @limit = v }
          o.on("--format FORMAT", %w[text json], "Output format: text or json") { |v| @format = v }
          o.on("-h", "--help", "Show this help") do
            say(o)
            help_shown = true
          end
        end

        parser.parse!(argv)
        help_shown ? :help : :ok
      end

      def collect_feed_observations(target)
        obs = []
        begin
          ind = Models::Indicator.parse(target)
          unless ind.cidr?
            workspace.indicators.find_covering(ind.to_s).each do |row|
              obs << {
                feed: row["feed_key"],
                indicator: row["indicator"],
                first_seen: row["first_seen"],
                last_seen: row["last_seen"],
                note: row["note"]
              }
            end
          end
        rescue InvalidIndicator
          # non-IP IOC
        end

        workspace.iocs.find(target).each do |row|
          obs << {
            feed: row["feed_key"],
            indicator: row["indicator"],
            first_seen: row["first_seen"],
            last_seen: row["last_seen"],
            note: row["note"]
          }
        end
        obs
      end

      def compute_diffs(history)
        ordered = history.reverse
        diffs = []
        ordered.each_cons(2) do |prev, curr|
          next if prev["verdict"] == curr["verdict"] &&
                  prev["score"].to_i == curr["score"].to_i &&
                  prev["feeds"].to_s == curr["feeds"].to_s

          prev_feeds = prev["feeds"].to_s.split(",").reject(&:empty?)
          curr_feeds = curr["feeds"].to_s.split(",").reject(&:empty?)
          diffs << {
            at: curr["triaged_at"],
            verdict_change: "#{prev['verdict']} -> #{curr['verdict']}",
            score_change: "#{prev['score']} -> #{curr['score']}",
            added_feeds: curr_feeds - prev_feeds,
            removed_feeds: prev_feeds - curr_feeds
          }
        end
        diffs
      end

      def render_text(report)
        say("")
        say(ui.section("Indicator Timeline: #{report[:target]}"))
        say("")

        unless report[:feed_observations].empty?
          say("  #{theme.paint('Feed Observations', :bold_cyan)}")
          rows = report[:feed_observations].map do |o|
            [theme.paint(o[:feed], :bold_white), o[:first_seen].to_s, o[:last_seen].to_s, o[:note].to_s]
          end
          ui.table(%w[FEED FIRST_SEEN LAST_SEEN NOTE], rows, indent: 4).each { |l| say(l) }
          say("")
        end

        unless report[:transitions].empty?
          say("  #{theme.paint('Verdict & Score Transitions', :bold_yellow)}")
          rows = report[:transitions].map do |d|
            [
              d[:at],
              d[:verdict_change],
              d[:score_change],
              d[:added_feeds].empty? ? "-" : "+#{d[:added_feeds].join(', ')}",
              d[:removed_feeds].empty? ? "-" : "-#{d[:removed_feeds].join(', ')}"
            ]
          end
          ui.table(%w[TIME VERDICT SCORE ADDED REMOVED], rows, indent: 4).each { |l| say(l) }
          say("")
        end

        if report[:triage_snapshots].empty?
          say("  #{theme.paint('No recorded triage history yet for this target.', :muted)}")
        else
          say("  #{theme.paint("Triage Snapshots (#{report[:triage_snapshots].size})", :bold_cyan)}")
          rows = report[:triage_snapshots].map do |s|
            [s["triaged_at"], s["mode"], ui.verdict_badge(s["verdict"]), "#{s['score']}/100", s["feeds"].to_s]
          end
          ui.table(%w[TRIAGED_AT MODE VERDICT SCORE FEEDS], rows, indent: 4).each { |l| say(l) }
        end
        say("")
      end
    end
  end
end
