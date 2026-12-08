# frozen_string_literal: true

require "optparse"
require "did_you_mean"

module Spectre
  module Application
    # CLI entry point: global option parsing + subcommand dispatch.
    class Main
      COMMANDS = {
        "triage"      => Commands::Triage,
        "resolve"     => Commands::Resolve,
        "sync"        => Commands::Sync,
        "sources"     => Commands::Sources,
        "db"          => Commands::Db,
        "geo"         => Commands::Geo,
        "attack"      => Commands::Attack,
        "interactive" => Commands::Interactive,
        "menu"        => Commands::Interactive
      }.freeze

      HELP_COMMANDS = [
        ["triage",      "Correlate IP(s) or URL(s) against the local cache (add --live to enrich)"],
        ["resolve",     "Convert URL(s) or hostname(s) to IP address(es)"],
        ["sync",        "Fetch keyless threat feeds into the local SQLite cache"],
        ["sources",     "List available data sources and their sync state"],
        ["db",          "Inspect or reset the local cache (stats|feeds|reset|path)"],
        ["geo",         "Manage local MaxMind .mmdb databases (status|import|download)"],
        ["attack",      "Query the cached MITRE ATT&CK knowledge base"],
        ["interactive", "Launch guided interactive mode (alias: menu)"]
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
               "#{theme.paint('<command>', :bold_cyan)} " \
               "#{theme.paint('[command options]', :muted)}"
        out << ""
        out << ui.section("Commands")
        out << ""
        HELP_COMMANDS.each do |cmd, desc|
          out << "    #{theme.paint(ui.pad_right(cmd, 13), :bold_cyan)} #{desc}"
        end

        out << ""
        out << ui.section("Global Options")
        out << ""
        [
          ["--data-dir DIR",  "Cache directory (default ./data, env SPECTRE_DATA_DIR)"],
          ["--timeout N",     "Network timeout in seconds (default #{Config::DEFAULT_TIMEOUT})"],
          ["--color",         "Force ANSI colours (or --no-color to disable)"],
          ["-i, --interactive", "Launch guided interactive mode"],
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
          ["spectre interactive",         "Use the guided interactive menu"]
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
