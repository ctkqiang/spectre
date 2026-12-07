# frozen_string_literal: true

require "optparse"

module Spectre
  module Application
    # CLI entry point: global option parsing + subcommand dispatch.
    class Main
      COMMANDS = {
        "sync"    => Commands::Sync,
        "triage"  => Commands::Triage,
        "db"      => Commands::Db,
        "geo"     => Commands::Geo,
        "attack"  => Commands::Attack,
        "sources" => Commands::Sources
      }.freeze

      BANNER = <<~BANNER
        spectre — offline-first incident response OSINT triage

        Usage: spectre [global options] <command> [command options]

        Commands:
          sync      Fetch keyless threat feeds into the local SQLite cache
          triage    Correlate an IP against the local cache (add --live to enrich)
          sources   List available data sources and their sync state
          db        Inspect or reset the local cache (stats|feeds|reset|path)
          geo       Manage local MaxMind .mmdb databases (status|import|download)
          attack    Query the cached MITRE ATT&CK knowledge base

        Global options:
          --data-dir DIR   Cache directory (default ./data, env SPECTRE_DATA_DIR)
          --timeout N      Network timeout in seconds (default 10)
          -v, --version    Print version
          -h, --help       Show this help

        Offline by default: `spectre triage <ip>` never opens a socket.
        Pass --live to allow RDAP / reverse DNS / Team Cymru lookups.
        Colour honours NO_COLOR, dumb terminals and --no-color.
      BANNER

      attr_reader :argv, :stdout, :stderr

      def initialize(argv, stdout: $stdout, stderr: $stderr)
        @argv = argv.dup
        @stdout = stdout
        @stderr = stderr
        @data_dir = nil
        @timeout = Config::DEFAULT_TIMEOUT
      end

      # @return [Integer] process exit status
      def call
        command_name = parse_global_options
        if command_name.nil?
          # bare invocation or --help/--version
          stdout.puts(BANNER) unless @handled
          return 0
        end

        klass = COMMANDS[command_name]
        unless klass
          stderr.puts("spectre: unknown command #{command_name.inspect}")
          stderr.puts(BANNER)
          return 2
        end

        klass.new(config: build_config, stdout: stdout, stderr: stderr).run(argv).then do |status|
          status.is_a?(Integer) ? status : 0
        end
      rescue UsageError => e
        stderr.puts("spectre: #{e.message}")
        2
      rescue OptionParser::ParseError => e
        stderr.puts("spectre: #{e.message}")
        stderr.puts("Run `spectre --help` for usage.")
        2
      rescue Error => e
        stderr.puts("spectre: error: #{e.message}")
        1
      end

      private

      def parse_global_options
        parser = OptionParser.new do |o|
          o.banner = BANNER
          o.on("--data-dir DIR", "Cache directory (default ./data)") { |v| @data_dir = v }
          o.on("--timeout N", Integer, "Network timeout in seconds") { |v| @timeout = v }
          o.on("-v", "--version", "Print version") do
            stdout.puts("spectre #{Spectre::VERSION}")
            @handled = true
            throw :done
          end
          o.on("-h", "--help", "Show this help") do
            stdout.puts(BANNER)
            @handled = true
            throw :done
          end
        end

        catch(:done) do
          parser.order!(argv)
          argv.shift
        end
      end

      def build_config
        Config.new(data_dir: @data_dir, timeout: @timeout).ensure_directories!
      end
    end
  end
end
