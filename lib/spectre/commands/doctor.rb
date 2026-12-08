# frozen_string_literal: true

require "json"
require "optparse"
require "time"

module Spectre
  module Commands
    # `spectre doctor` — offline health diagnostics for the local SQLite cache,
    # feeds (stale/failing), MaxMind GeoIP databases, and MITRE ATT&CK KB.
    class Doctor < Base
      STALE_DAYS = 7

      def run(argv)
        return 0 if parse_options(argv) == :help

        checks = run_checks
        has_errors = checks.any? { |c| c[:status] == "error" }

        if @format == "json"
          stdout.print(JSON.pretty_generate(
            healthy: !has_errors,
            checks: checks
          ) + "\n")
          return has_errors ? 1 : 0
        end

        say("")
        say(ui.section("Spectre Diagnostics"))
        say("")

        rows = checks.map do |c|
          badge_kind = case c[:status]
                       when "ok"    then :ok
                       when "warn"  then :warn
                       else              :error
                       end
          [
            theme.paint(c[:name], :bold_white),
            ui.status_badge(c[:status].upcase, badge_kind),
            c[:detail],
            theme.paint(c[:hint] || "-", :muted)
          ]
        end

        ui.table(%w[CHECK STATUS DETAIL HINT], rows, indent: 2).each { |l| say(l) }
        say("")
        has_errors ? 1 : 0
      ensure
        @workspace&.close
      end

      private

      def parse_options(argv)
        help_shown = false
        @format = "text"

        parser = OptionParser.new do |o|
          o.banner = "Usage: spectre doctor [options]"
          o.on("--format FORMAT", %w[text json], "Output format: text or json") { |v| @format = v }
          o.on("-h", "--help", "Show this help") do
            say(o)
            help_shown = true
          end
        end

        parser.parse!(argv)
        help_shown ? :help : :ok
      end

      def run_checks
        checks = []

        # 1. Database integrity
        integrity = workspace.db.scalar("PRAGMA integrity_check").to_s
        stats = workspace.stats
        checks << {
          name: "SQLite Cache",
          status: integrity == "ok" ? "ok" : "error",
          detail: "schema v#{stats[:schema_version]}, integrity=#{integrity}",
          hint: integrity == "ok" ? nil : "Run `spectre db reset --yes && spectre sync --all`"
        }

        # 2. Indicator & IOC coverage
        total_records = stats[:indicators] + stats[:iocs]
        checks << {
          name: "Threat Intel Cache",
          status: total_records.positive? ? "ok" : "warn",
          detail: "#{stats[:indicators]} IP/CIDR + #{stats[:iocs]} IOCs across #{stats[:feeds]} feed(s)",
          hint: total_records.positive? ? nil : "Run `spectre sync --all`"
        }

        # 3. Failing or stale feeds
        feeds = workspace.feeds.all
        failing = feeds.select { |f| f.last_status == "error" }
        stale = feeds.select { |f| stale?(f.last_sync_at) }
        feed_status = if failing.any?
                        "warn"
                      elsif stale.any?
                        "warn"
                      else
                        "ok"
                      end
        feed_detail = "#{feeds.size} synced, #{failing.size} failing, #{stale.size} stale (>#{STALE_DAYS}d)"
        feed_hint = if failing.any?
                      "Failing: #{failing.map(&:source_key).first(5).join(', ')}"
                    elsif stale.any?
                      "Run `spectre sync --all` to refresh stale feeds"
                    end
        checks << { name: "Feed Freshness", status: feed_status, detail: feed_detail, hint: feed_hint }

        # 4. GeoIP databases
        city_ok = File.file?(config.geo_city_path)
        asn_ok  = File.file?(config.geo_asn_path)
        checks << {
          name: "Offline GeoIP (.mmdb)",
          status: (city_ok && asn_ok) ? "ok" : "warn",
          detail: "City: #{city_ok ? 'ready' : 'missing'}, ASN: #{asn_ok ? 'ready' : 'missing'}",
          hint: (city_ok && asn_ok) ? nil : "Run `spectre geo download --type city && spectre geo download --type asn`"
        }

        # 5. MITRE ATT&CK KB
        kb_ok = stats[:attack_techniques].positive?
        checks << {
          name: "MITRE ATT&CK KB",
          status: kb_ok ? "ok" : "warn",
          detail: "#{stats[:attack_techniques]} techniques, #{stats[:attack_groups]} groups",
          hint: kb_ok ? nil : "Optional: `spectre sync --source mitre_attack`"
        }

        # 6. IR Workspace state
        checks << {
          name: "IR Workspace",
          status: "ok",
          detail: "#{stats[:cases]} cases, #{stats[:watchlist]} watched, #{stats[:allowlist]} allowlisted, #{stats[:custom_feeds]} custom feeds",
          hint: nil
        }

        checks
      end

      def stale?(ts)
        return false if ts.nil? || ts.to_s.empty?

        ((Time.now.utc - Time.parse("#{ts} UTC")) / 86_400.0) >= STALE_DAYS
      rescue ArgumentError
        false
      end
    end
  end
end
