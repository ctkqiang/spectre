# frozen_string_literal: true

require "json"
require "optparse"

module Spectre
  module Commands
    # `spectre retrohunt` — re-evaluate all watched indicators against the latest
    # local feed cache and alert on newly surfaced hits or verdict escalations.
    class Retrohunt < Base
      VERDICT_RANK = {
        "unknown"    => 0,
        "clean"      => 1,
        "low"        => 2,
        "suspicious" => 3,
        "malicious"  => 4
      }.freeze

      # Shared helper callable from both `spectre retrohunt` and `spectre sync`.
      def self.evaluate(workspace:, config:)
        items = workspace.watchlist.all
        return { checked: 0, escalations: [], changes: [] } if items.empty?

        engine = ::Spectre::Triage::Engine.new(workspace: workspace, config: config)
        escalations = []
        changes = []

        items.each do |item|
          res = engine.call(item["value"], live: false, resolve: false,
                                           type_hint: item["ioc_type"].to_sym,
                                           record_history: true)

          prev_verdict = item["last_verdict"].to_s
          prev_score   = item["last_score"].to_i
          prev_hits    = item["last_hits"].to_i
          curr_verdict = res.verdict.to_s
          curr_score   = res.score.to_i
          curr_hits    = res.findings.size

          escalated = VERDICT_RANK.fetch(curr_verdict, 0) > VERDICT_RANK.fetch(prev_verdict, 0) ||
                      curr_score > prev_score || curr_hits > prev_hits

          changed = prev_verdict != curr_verdict || prev_score != curr_score || prev_hits != curr_hits

          entry = {
            value: item["value"],
            ioc_type: item["ioc_type"],
            label: item["label"],
            previous_verdict: prev_verdict,
            current_verdict: curr_verdict,
            previous_score: prev_score,
            current_score: curr_score,
            previous_hits: prev_hits,
            current_hits: curr_hits,
            feeds: res.feeds,
            escalated: escalated
          }

          escalations << entry if escalated
          changes << entry if changed

          workspace.watchlist.update_check(item["id"], verdict: curr_verdict, score: curr_score, hits: curr_hits)
        end

        { checked: items.size, escalations: escalations, changes: changes }
      end

      def run(argv)
        return 0 if parse_options(argv) == :help

        report = self.class.evaluate(workspace: workspace, config: config)

        if @format == "json"
          stdout.print(JSON.pretty_generate(report) + "\n")
        else
          render_text(report)
        end

        return 1 if @fail_on_escalation && report[:escalations].any?

        0
      ensure
        @workspace&.close
      end

      private

      def parse_options(argv)
        help_shown = false
        @format = "text"

        parser = OptionParser.new do |o|
          o.banner = "Usage: spectre retrohunt [options]"
          o.on("--format FORMAT", %w[text json], "Output format: text or json") { |v| @format = v }
          o.on("--fail-on-escalation", "Exit 1 if any watched indicator escalated") { @fail_on_escalation = true }
          o.on("-h", "--help", "Show this help") do
            say(o)
            help_shown = true
          end
        end

        parser.parse!(argv)
        help_shown ? :help : :ok
      end

      def render_text(report)
        say("")
        say(ui.section("Retro-Hunt Report (#{report[:checked]} watched indicator(s))"))
        say("")

        if report[:checked].zero?
          say("  #{theme.paint('Watchlist is empty. Add targets with `spectre watch add <target>`.', :muted)}")
          say("")
          return
        end

        if report[:escalations].empty?
          say("  #{ui.status_badge('no escalations', :ok)} All #{report[:checked]} watched indicator(s) unchanged or lower.")
          say("")
          return
        end

        ui.callout(
          "#{report[:escalations].size} watched indicator(s) escalated after feed update!",
          title: "RETRO-HUNT ALERT",
          style: :error,
          indent: 2
        ).each { |l| say(l) }
        say("")

        rows = report[:escalations].map do |e|
          [
            theme.paint(e[:value], :bold_white),
            e[:ioc_type].upcase,
            "#{e[:previous_verdict]} -> #{e[:current_verdict]}",
            "#{e[:previous_score]} -> #{e[:current_score]}",
            e[:feeds].join(", "),
            e[:label] || "-"
          ]
        end
        ui.table(%w[TARGET TYPE VERDICT SCORE FEEDS LABEL], rows, indent: 2).each { |l| say(l) }
        say("")
      end
    end
  end
end
