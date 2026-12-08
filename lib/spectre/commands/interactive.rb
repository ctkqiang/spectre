# frozen_string_literal: true

module Spectre
  module Commands
    # `spectre interactive` (alias: `menu`) — guided, beginner-friendly interactive mode.
    class Interactive < Base
      MENU_ITEMS = [
        ["1", "Triage IP or URL", "offline cache lookup (URLs converted to IP)"],
        ["2", "Triage IP or URL", "live RDAP / PTR / ASN enrichment"],
        ["3", "Sync threat feeds", "download keyless OSINT feeds into SQLite"],
        ["4", "Sources & cache stats", "inspect synced feeds and local DB"],
        ["5", "Offline GeoIP status", "check or download MaxMind .mmdb files"],
        ["6", "Search MITRE ATT&CK", "query cached techniques and threat groups"],
        ["0", "Exit", "quit interactive mode"]
      ].freeze

      def run(_argv = [])
        say("")
        say(ui.brand_header)

        loop do
          render_menu
          choice = prompt("Choose an option [0-6] or type an IP/URL to triage")
          break if choice.nil? || %w[0 q quit exit].include?(choice.downcase)

          handle_choice(choice)
        end

        say("")
        say("  #{theme.paint('Goodbye.', :muted)}")
        0
      rescue Interrupt
        say("")
        say("  #{theme.paint('Interrupted. Goodbye.', :muted)}")
        0
      ensure
        @workspace&.close
      end

      private

      def render_menu
        status_lines = build_status_lines
        say("")
        say(ui.panel(status_lines,
                     title: theme.paint("INTERACTIVE MODE", :brand),
                     right_title: ui.mode_badge(:offline),
                     border_style: :accent))
        say("")

        MENU_ITEMS.each do |num, title, desc|
          key = theme.paint("[#{num}]", num == "0" ? :muted : :bold_cyan)
          label = theme.paint(ui.pad_right(title, 24), num == "0" ? :muted : :bold_white)
          say("    #{key} #{label} #{theme.paint(desc, :muted)}")
        end
        say("")
      end

      def build_status_lines
        stats = safe_stats
        city_ok = File.file?(config.geo_city_path)
        asn_ok  = File.file?(config.geo_asn_path)

        cache_val = if stats[:indicators].positive?
                      ui.status_badge("#{ui.format_number(stats[:indicators])} indicators (#{stats[:feeds]} feeds)", :ok)
                    else
                      ui.status_badge("empty — select [3] to sync feeds", :warn)
                    end

        geo_val = if city_ok && asn_ok
                    ui.status_badge("City + ASN ready", :ok)
                  elsif city_ok || asn_ok
                    ui.status_badge(city_ok ? "City ready (ASN missing)" : "ASN ready (City missing)", :warn)
                  else
                    ui.status_badge("not installed — select [5]", :muted)
                  end

        kb_val = if stats[:attack_techniques].positive?
                   ui.status_badge("#{ui.format_number(stats[:attack_techniques])} techniques", :ok)
                 else
                   ui.status_badge("not synced", :muted)
                 end

        ui.kv(
          [
            ["Cache", cache_val],
            ["GeoIP", geo_val],
            ["ATT&CK", kb_val]
          ],
          indent: 0,
          label_width: 7
        )
      end

      def safe_stats
        ws = Store::Workspace.new(config).open
        ws.stats
      ensure
        ws&.close
      end

      def handle_choice(choice)
        case choice
        when "1" then run_triage_prompt(live: false)
        when "2" then run_triage_prompt(live: true)
        when "3" then run_sync_prompt
        when "4" then run_status_view
        when "5" then run_geo_prompt
        when "6" then run_attack_prompt
        else
          if looks_like_target?(choice)
            dispatch(Triage, [choice])
          else
            say("")
            ui.callout("Unrecognized choice #{choice.inspect}. Pick 0-6 or enter an IP address or URL.",
                       style: :warn).each { |l| say(l) }
          end
        end
      rescue Spectre::Error => e
        say("")
        ui.callout(e.message, title: "Error", style: :error).each { |l| say(l) }
      end

      def run_triage_prompt(live:)
        mode_label = live ? "live" : "offline"
        raw = prompt("Enter IP(s) or URL(s) separated by spaces (#{mode_label}, blank to cancel)")
        return if raw.nil? || raw.empty?

        targets = raw.split(/\s+/)
        args = targets + (live ? ["--live"] : [])
        dispatch(Triage, args)
      end

      def run_sync_prompt
        ans = prompt("Sync all indicator feeds now? [Y/n] (type 'kb' to also include MITRE ATT&CK)")
        return if ans.nil? || %w[n no].include?(ans.downcase)

        args = ["--all"]
        args << "--with-kb" if ans.downcase == "kb"
        dispatch(Sync, args)
      end

      def run_status_view
        dispatch(Db, ["stats"])
        dispatch(Sources, [])
      end

      def run_geo_prompt
        dispatch(Geo, ["status"])
        ans = prompt("Download free GeoIP databases now? [city / asn / both / Enter to skip]")
        return if ans.nil? || ans.empty?

        case ans.downcase
        when "city" then dispatch(Geo, ["download", "--type", "city"])
        when "asn"  then dispatch(Geo, ["download", "--type", "asn"])
        when "both"
          dispatch(Geo, ["download", "--type", "city"])
          dispatch(Geo, ["download", "--type", "asn"])
        end
      end

      def run_attack_prompt
        query = prompt("Search MITRE ATT&CK (e.g. phishing, APT29, T1059; blank to cancel)")
        return if query.nil? || query.empty?

        dispatch(Attack, ["search", query])
      end

      def dispatch(klass, args)
        klass.new(config: config, stdout: stdout, stderr: stderr, stdin: stdin, options: options).run(args)
      end

      def prompt(label)
        arrow = theme.paint(theme.glyph(:bullet), :accent)
        stdout.print("  #{arrow} #{theme.paint(label, :bold_white)}: ")
        stdout.flush
        line = stdin.gets
        line&.strip
      end

      def looks_like_target?(str)
        return true if Services::UrlResolver.url?(str)

        Models::Indicator.parse(str)
        true
      rescue InvalidIndicator
        false
      end
    end
  end
end
