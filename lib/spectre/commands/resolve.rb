# frozen_string_literal: true

require "json"
require "optparse"

module Spectre
  module Commands
    # `spectre resolve <url> [...]` — convert URL(s) to IP address(es).
    class Resolve < Base
      def initialize(url_resolver: nil, **kwargs)
        super(**kwargs)
        @url_resolver = url_resolver || Services::UrlResolver.new
      end

      def run(argv)
        return 0 if parse_options(argv) == :help

        error!("no URL given. Usage: spectre resolve <url> [...]") if argv.empty?

        records = argv.map do |raw|
          host = @url_resolver.extract_host(raw)
          ips = @url_resolver.resolve_all(raw)
          { url: raw, host: host, ip: ips.first, ips: ips }
        end

        if @format == "json"
          payload = records.size == 1 ? records.first : { results: records }
          stdout.puts(JSON.pretty_generate(payload))
        else
          render_text(records)
        end

        0
      rescue InvalidIndicator => e
        error!(e.message)
      end

      private

      def parse_options(argv)
        help_shown = false
        parser = OptionParser.new do |o|
          o.banner = "Usage: spectre resolve <url> [options]"
          o.on("-a", "--all", "Show all resolved IP addresses for each URL") { @all = true }
          o.on("--format FORMAT", %w[text json], "Output format: text (default) or json") do |v|
            @format = v
          end
          o.on("-h", "--help", "Show this help") do
            say(o)
            help_shown = true
          end
        end

        parser.parse!(argv)
        help_shown ? :help : :ok
      end

      def render_text(records)
        if records.size == 1 && !@all
          say(records.first[:ip])
          return
        end

        rows = records.map do |r|
          ip_text = @all ? r[:ips].join(", ") : r[:ip]
          [r[:url], r[:host], @theme.paint(ip_text, :bold_white)]
        end

        say("")
        ui.table(%w[URL HOST IP], rows, indent: 2).each { |line| say(line) }
        say("")
      end
    end
  end
end
