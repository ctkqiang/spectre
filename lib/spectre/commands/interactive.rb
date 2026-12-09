# frozen_string_literal: true

module Spectre
  module Commands
    # `spectre interactive` (aliases: `tui`, `menu`) — guided interactive IR
    # workspace, dressed as a red-team ops console.
    class Interactive < Base
      MENU_ITEMS = [
        ["1", "Triage IOC (offline)",   "IP, URL, domain, hash, JA3, CVE, or URI path"],
        ["2", "Triage IOC (--live)",    "opt-in RDAP / PTR / ASN / DNS / TLS / RPKI"],
        ["3", "Threat Hunt / Sweep",    "extract IOCs from file/text or sweep CIDR/ASN"],
        ["4", "Search Intel & KBs",     "CISA KEV/CVEs, MITRE ATT&CK, or feed catalog"],
        ["5", "Cases & Retro-Hunt",     "manage incident cases, watchlist, and retro-hunt"],
        ["6", "Sync threat feeds",      "download keyless OSINT feeds (all or by group)"],
        ["7", "Health, Sources & DB",   "cache stats, allowlist, custom feeds, doctor"],
        ["8", "Offline GeoIP status",   "check or download MaxMind .mmdb files"],
        ["0", "Exit",                   "quit interactive mode"]
      ].freeze

      def run(_argv = [])
        say("")
        say(ui.brand_header)
        say("")
        say("  #{theme.paint(theme.glyph(:flag), :accent)} " \
            "#{theme.paint('RED TEAM OPS', :hacker)} " \
            "#{theme.paint('— offline by default; no packet leaves this box unless you pass --live.', :muted)}")

        loop do
          render_menu
          choice = prompt("Choose [0-8] or type any IOC (IP/URL/domain/hash/CVE) to triage")
          break if choice.nil? || %w[0 q quit exit].include?(choice.downcase)

          handle_choice(choice)
        end

        say("")
        say("  #{theme.paint(theme.glyph(:skull), :accent)} #{theme.paint('Goodbye.', :muted)}")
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
                     title: theme.paint("RED TEAM // INTERACTIVE MODE", :brand),
                     right_title: ui.mode_badge(:offline),
                     border_style: :accent))
        say("")

        MENU_ITEMS.each do |num, title, desc|
          marker = theme.paint(theme.glyph(:flag), num == "0" ? :muted : :accent)
          key = theme.paint("[#{num}]", num == "0" ? :muted : :bold_red)
          label = theme.paint(ui.pad_right(title, 24), num == "0" ? :muted : :bold_white)
          say("    #{marker} #{key} #{label} #{theme.paint(desc, :muted)}")
        end
        say("")
        say("    #{theme.paint(theme.glyph(:chevron), :accent)} " \
            "#{theme.paint('red-team console ready — enter a number, or paste any IOC', :muted)}")
        say("")
      end

      def build_status_lines
        stats = safe_stats
        city_ok = File.file?(config.geo_city_path)
        asn_ok  = File.file?(config.geo_asn_path)

        total = stats[:indicators] + stats[:iocs]
        cache_val = if total.positive?
                      ui.status_badge("#{ui.format_number(stats[:indicators])} IPs + #{ui.format_number(stats[:iocs])} IOCs (#{stats[:feeds]} feeds)", :ok)
                    else
                      ui.status_badge("empty — select [6] to sync feeds", :warn)
                    end

        geo_val = if city_ok && asn_ok
                    ui.status_badge("City + ASN ready", :ok)
                  elsif city_ok || asn_ok
                    ui.status_badge(city_ok ? "City ready (ASN missing)" : "ASN ready (City missing)", :warn)
                  else
                    ui.status_badge("not installed — select [8]", :muted)
                  end

        kb_val = if stats[:attack_techniques].positive?
                   ui.status_badge("#{ui.format_number(stats[:attack_techniques])} techniques", :ok)
                 else
                   ui.status_badge("not synced", :muted)
                 end

        ir_val = ui.status_badge("#{stats[:cases]} cases • #{stats[:watchlist]} watched • #{stats[:allowlist]} allowlisted", :muted)

        ui.kv(
          [
            ["Cache", cache_val],
            ["GeoIP", geo_val],
            ["ATT&CK", kb_val],
            ["IR", ir_val]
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
        when "3" then run_hunt_or_sweep_prompt
        when "4" then run_search_prompt
        when "5" then run_cases_prompt
        when "6" then run_sync_prompt
        when "7" then run_status_view
        when "8" then run_geo_prompt
        else
          if looks_like_target?(choice)
            dispatch(Triage, [choice])
          else
            say("")
            ui.callout("Unrecognized choice #{choice.inspect}. Pick 0-8 or enter any IOC.",
                       style: :warn).each { |l| say(l) }
          end
        end
      rescue Spectre::Error => e
        say("")
        ui.callout(e.message, title: "Error", style: :error).each { |l| say(l) }
      end

      def run_triage_prompt(live:)
        mode_label = live ? "live" : "offline"
        raw = prompt("Enter IOC(s) separated by spaces (#{mode_label}, blank to cancel)")
        return if raw.nil? || raw.empty?

        targets = raw.split(/\s+/)
        args = targets + (live ? ["--live"] : [])
        dispatch(Triage, args)
      end

      def run_hunt_or_sweep_prompt
        sub = prompt("Choose [hunt <file> / sweep <cidr> / email <file.eml> / log <file>]")
        return if sub.nil? || sub.empty?

        parts = sub.split(/\s+/)
        cmd = parts.shift.downcase
        case cmd
        when "hunt"  then dispatch(Hunt, parts)
        when "sweep" then dispatch(Sweep, parts)
        when "email" then dispatch(Email, parts)
        when "log"   then dispatch(Log, parts)
        else
          if sub.include?("/") && !File.file?(sub)
            dispatch(Sweep, [sub])
          elsif File.file?(sub)
            dispatch(Hunt, [sub])
          else
            say("  #{theme.paint('Specify: hunt <file>, sweep <cidr>, email <file.eml>, or log <file>.', :muted)}")
          end
        end
      end

      def run_search_prompt
        sub = prompt("Search [cve <term> / attack <term> / catalog <term>]")
        return if sub.nil? || sub.empty?

        parts = sub.split(/\s+/)
        kind = parts.shift.downcase
        case kind
        when "cve", "kev" then dispatch(Cve, parts.empty? ? ["list"] : parts)
        when "catalog"    then dispatch(Catalog, parts.empty? ? ["list"] : ["search", *parts])
        when "attack"     then dispatch(Attack, parts.empty? ? ["stats"] : ["search", *parts])
        else
          dispatch(Attack, ["search", sub])
        end
      end

      def run_cases_prompt
        sub = prompt("Choose [cases / watch / retrohunt / timeline <target>]")
        return if sub.nil? || sub.empty?

        parts = sub.split(/\s+/)
        case parts.shift.downcase
        when "cases", "case" then dispatch(Case, parts.empty? ? ["list"] : parts)
        when "watch"         then dispatch(Watch, parts.empty? ? ["list"] : parts)
        when "retrohunt"     then dispatch(Retrohunt, parts)
        when "timeline"      then dispatch(Timeline, parts)
        else
          dispatch(Case, ["list"])
        end
      end

      def run_sync_prompt
        ans = prompt("Sync [all / group:<name> / kb / n to cancel]")
        return if ans.nil? || ans.empty? || %w[n no].include?(ans.downcase)

        args = if ans.downcase.start_with?("group:")
                 ["--group", ans.split(":", 2).last.strip]
               elsif ans.downcase == "kb"
                 ["--all", "--with-kb"]
               else
                 ["--all"]
               end
        dispatch(Sync, args)
      end

      def run_status_view
        dispatch(Doctor, [])
        dispatch(Db, ["stats"])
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

      def dispatch(klass, args)
        klass.new(config: config, stdout: stdout, stderr: stderr, stdin: stdin, options: options).run(args)
      end

      def prompt(label)
        arrow = theme.paint(theme.glyph(:chevron), :accent)
        stdout.print("  #{arrow} #{theme.paint(label, :bold_white)}: ")
        stdout.flush
        line = stdin.gets
        line&.strip
      end

      def looks_like_target?(str)
        return true if Services::UrlResolver.url?(str)

        ioc = Models::Ioc.parse(str)
        !ioc.cidr?
      rescue InvalidIndicator
        false
      end
    end
  end
end
