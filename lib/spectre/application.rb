# frozen_string_literal: true

require "optparse"
require "did_you_mean"

module Spectre
  module Application
    # CLI entry point: global option parsing + subcommand dispatch.
    class Main
      COMMANDS = {
        "triage"       => Commands::Triage,
        "hunt"         => Commands::Hunt,
        "sweep"        => Commands::Sweep,
        "email"        => Commands::Email,
        "log"          => Commands::Log,
        "resolve"      => Commands::Resolve,
        "cve"          => Commands::Cve,
        "catalog"      => Commands::Catalog,
        "allowlist"    => Commands::Allowlist,
        "feeds"        => Commands::Feeds,
        "case"         => Commands::Case,
        "watch"        => Commands::Watch,
        "retrohunt"    => Commands::Retrohunt,
        "timeline"     => Commands::Timeline,
        "export-rules" => Commands::ExportRules,
        "defang"       => Commands::Defang,
        "refang"       => Commands::Refang,
        "doctor"       => Commands::Doctor,
        "serve"        => Commands::Serve,
        "sync"         => Commands::Sync,
        "sources"      => Commands::Sources,
        "db"           => Commands::Db,
        "geo"          => Commands::Geo,
        "attack"       => Commands::Attack,
        "interactive"  => Commands::Interactive,
        "tui"          => Commands::Interactive,
        "menu"         => Commands::Interactive
      }.freeze

      HELP_COMMANDS = [
        ["triage",       "Correlate IP, URL, domain, hash, JA3, CVE, or file offline (--live to enrich)"],
        ["hunt",         "Extract, refang, and bulk-triage IOCs from logs/files/stdin"],
        ["sweep",        "Sweep a CIDR subnet or ASN against the local threat cache"],
        ["email",        "Offline phishing triage of an .eml file (headers, links, attachments)"],
        ["log",          "Correlate Zeek TSV/JSON or Suricata eve.json logs offline"],
        ["resolve",      "Convert URL(s) or hostname(s) to IP address(es)"],
        ["cve",          "Query CISA KEV & CVE catalog (lookup, search, --ransomware)"],
        ["catalog",      "Search synced OSINT threat intel feed directories"],
        ["allowlist",    "Manage known-good allowlist entries (add|remove|list|check)"],
        ["feeds",        "Manage/import custom & private threat feeds (TXT/CSV/JSON/STIX/MISP)"],
        ["case",         "Incident case workspaces (new|list|show|add|note|tag|export)"],
        ["watch",        "Manage watchlist indicators for ongoing retro-hunting"],
        ["retrohunt",    "Re-evaluate watched IOCs and alert on escalations"],
        ["timeline",     "Show feed history and verdict/score transitions for an IOC"],
        ["export-rules", "Generate Sigma, YARA, Suricata, SPL, KQL, iptables, or nftables rules"],
        ["defang",       "Defang URLs/domains/IPs safely (companion: `refang`)"],
        ["sync",         "Fetch keyless/custom feeds into SQLite (--concurrency, --quiet)"],
        ["sources",      "List available data sources and their sync state"],
        ["doctor",       "Run offline diagnostics on DB, feeds, GeoIP, and ATT&CK KB"],
        ["serve",        "Start loopback offline JSON REST API or stdio MCP server (--mcp)"],
        ["db",           "Inspect or reset the local cache (stats|feeds|reset|path)"],
        ["geo",          "Manage local MaxMind .mmdb databases (status|import|download)"],
        ["attack",       "Query the cached MITRE ATT&CK knowledge base"],
        ["interactive",  "Red-team ops console: guided interactive IR workspace (aliases: tui, menu)"]
      ].freeze

      attr_reader :argv, :stdout, :stderr, :stdin

      def initialize(argv, stdout: $stdout, stderr: $stderr, stdin: $stdin)
        @argv = argv.dup
        @stdout = stdout
        @stderr = stderr
        @stdin = stdin
        @data_dir = nil
        @timeout = Config::DEFAULT_TIMEOUT
        @color = nil
      end

      # @return [Integer] process exit status
      def call
        command_name = parse_global_options
        if command_name.nil?
          stdout.puts(render_help(stdout)) unless @handled
          return 0
        end

        klass = COMMANDS[command_name]
        unless klass
          render_unknown_command(command_name)
          return 2
        end

        klass.new(
          config: build_config,
          stdout: stdout,
          stderr: stderr,
          stdin: stdin,
          options: { color: @color }
        ).run(argv).then do |status|
          status.is_a?(Integer) ? status : 0
        end
      rescue UsageError => e
        render_error(e.message)
        2
      rescue OptionParser::ParseError => e
        render_error(e.message, hint: "Run `spectre --help` for usage.")
        2
      rescue Error => e
        render_error("error: #{e.message}")
        1
      end

      private

      def parse_global_options
        parser = OptionParser.new do |o|
          o.on("--data-dir DIR", "Cache directory (default ./data)") { |v| @data_dir = v }
          o.on("--timeout N", Integer, "Network timeout in seconds") { |v| @timeout = v }
          o.on("--no-color", "Disable ANSI colours") { @color = false }
          o.on("--color", "Force ANSI colours") { @color = true }
          o.on("-i", "--interactive", "Launch guided interactive mode") do
            @launch_interactive = true
            throw :done
          end
          o.on("-v", "--version", "Print version") do
            stdout.puts("spectre #{Spectre::VERSION}")
            @handled = true
            throw :done
          end
          o.on("-h", "--help", "Show this help") do
            stdout.puts(render_help(stdout))
            @handled = true
            throw :done
          end
        end

        result = catch(:done) do
          parser.order!(argv)
          argv.shift
        end
        return "interactive" if @launch_interactive

        result
      end

      def build_config
        Config.new(data_dir: @data_dir, timeout: @timeout).ensure_directories!
      end

      def render_help(io)
        theme = UI::Theme.new(io: io, color: @color)
        ui = UI::Renderer.new(theme: theme)

        out = [""]
        out << ui.brand_header
        out << ""
        out << "  #{theme.paint('Usage:', :bold_white)} #{theme.paint('spectre', :brand)} " \
               "#{theme.paint('[global options]', :muted)} " \
               "#{theme.paint('<command>', :bold_red)} " \
               "#{theme.paint('[command options]', :muted)}"
        out << ""
        out << ui.section("Commands")
        out << ""
        HELP_COMMANDS.each do |cmd, desc|
          out << "    #{theme.paint(ui.pad_right(cmd, 13), :bold_red)} #{desc}"
        end

        out << ""
        out << ui.section("Global Options")
        out << ""
        [
          ["--data-dir DIR",  "Cache directory (default ./data, env SPECTRE_DATA_DIR)"],
          ["--timeout N",     "Network timeout in seconds (default #{Config::DEFAULT_TIMEOUT})"],
          ["--color",         "Force ANSI colours (or --no-color to disable)"],
          ["-i, --interactive", "Launch the red-team ops console"],
          ["-v, --version",   "Print version"],
          ["-h, --help",      "Show this help"]
        ].each do |flag, desc|
          out << "    #{theme.paint(ui.pad_right(flag, 19), :yellow)} #{theme.paint(desc, :muted)}"
        end

        out << ""
        out << ui.section("Quick Start")
        out << ""
        [
          ["spectre sync --all",          "Download keyless threat feeds once"],
          ["spectre triage 1.2.3.4",      "Offline triage (zero packets leave your machine)"],
          ["spectre triage 8.8.8.8 --live", "Opt into live RDAP / PTR / ASN lookups"],
          ["spectre interactive",         "Red-team ops console (aliases: tui, menu, -i)"]
        ].each do |example, desc|
          out << "    #{theme.paint('$', :muted)} #{theme.paint(ui.pad_right(example, 31), :bold_white)} " \
                 "#{theme.paint("# #{desc}", :muted)}"
        end

        out << ""
        out.concat(ui.callout(
                     "Offline by default: `spectre triage <ip>` never opens a socket. Pass `--live` to enrich.",
                     style: :info
                   ))
        out << ""
        out.join("\n")
      end

      def render_unknown_command(command_name)
        suggestions = DidYouMean::SpellChecker.new(dictionary: COMMANDS.keys).correct(command_name)
        hint = if suggestions.any?
                 "Did you mean: #{suggestions.join(', ')}? Run `spectre --help` for all commands."
               else
                 "Run `spectre --help` to see all available commands."
               end
        render_error("unknown command #{command_name.inspect}", hint: hint)
      end

      def render_error(message, hint: nil)
        err_theme = UI::Theme.new(io: stderr, color: @color)
        err_ui = UI::Renderer.new(theme: err_theme)

        err_ui.callout("spectre: #{message}", style: :error, indent: 0).each { |l| stderr.puts(l) }
        return unless hint

        bar = err_theme.paint(err_theme.glyph(:v), :muted)
        stderr.puts("#{bar}   #{err_theme.paint(hint, :muted)}")
      end
    end
  end
end
