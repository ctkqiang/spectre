# frozen_string_literal: true

require "optparse"

module Spectre
  module Commands
    # `spectre export-rules [targets...] --format sigma|yara|suricata|spl|kql|iptables|nftables`
    class ExportRules < Base
      def run(argv)
        return 0 if parse_options(argv) == :help

        items = collect_items(argv)
        error!("no IOCs provided. Pass targets, --case <KEY>, or --file <PATH>") if items.empty?

        output = Services::RuleExporter.new.export(items, format: @format, title: @title)
        stdout.print(output)
        0
      ensure
        @workspace&.close
      end

      private

      def parse_options(argv)
        help_shown = false
        @format = "sigma"
        @title = "Spectre IOC Detection"
        @only_malicious = false

        parser = OptionParser.new do |o|
          o.banner = "Usage: spectre export-rules [targets...] --format FORMAT [options]"
          o.on("--format FMT", Services::RuleExporter::FORMATS,
               "Rule format: #{Services::RuleExporter::FORMATS.join(', ')}") { |v| @format = v }
          o.on("--case CASE_KEY", "Export IOCs from an incident case") { |v| @case_key = v }
          o.on("--file PATH", "Read targets (one per line) from a file") { |v| @file = v }
          o.on("--title TEXT", "Rule title/name") { |v| @title = v }
          o.on("--only-flagged", "Only include targets that have hits in the local cache") { @only_malicious = true }
          o.on("-h", "--help", "Show this help") do
            say(o)
            help_shown = true
          end
        end

        parser.parse!(argv)
        help_shown ? :help : :ok
      end

      def collect_items(argv)
        items = []

        if @case_key
          rec = workspace.cases.find(@case_key) || error!("unknown case #{@case_key.inspect}")
          @title = "Spectre Case #{rec['case_key']}: #{rec['title']}" if @title == "Spectre IOC Detection"
          rec["items"].each do |it|
            next if @only_malicious && it["score"].to_i <= 0

            items << { type: it["ioc_type"].to_sym, value: it["value"] }
          end
        end

        raw_targets = argv.dup
        if @file
          error!("file not found: #{@file}") unless File.file?(@file)
          raw_targets.concat(File.readlines(@file, chomp: true).map { |l| l.sub(/#.*/, "").strip }.reject(&:empty?))
        end

        unless raw_targets.empty?
          engine = @only_malicious ? ::Spectre::Triage::Engine.new(workspace: workspace, config: config) : nil
          raw_targets.each do |raw|
            ioc = Models::Ioc.parse(raw)
            if engine
              res = engine.call(raw, live: false, resolve: false, record_history: false)
              next if res.findings.empty?
            end
            items << { type: ioc.type, value: ioc.value }
          end
        end

        items
      end
    end
  end
end
