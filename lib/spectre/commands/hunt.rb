# frozen_string_literal: true

require "json"
require "optparse"

module Spectre
  module Commands
    # `spectre hunt [file ...]` — extract, refang, deduplicate, and bulk-triage
    # all IOCs (IPs, URLs, domains, hashes, CVEs) from logs, notes, or stdin.
    class Hunt < Base
      VERDICT_ORDER = %w[unknown clean low suspicious malicious].freeze

      def run(argv)
        return 0 if parse_options(argv) == :help

        text = read_input(argv)
        error!("no input provided. Usage: spectre hunt <file> [...] or --stdin") if text.strip.empty?

        extractor = Services::IocExtractor.new
        extracted = extractor.extract(text, include_private: @include_private)

        if extracted[:all].empty?
          say("")
          ui.callout("No IOCs found in the provided input.", style: :info).each { |l| say(l) }
          say("")
          return 0
        end

        engine = ::Spectre::Triage::Engine.new(workspace: workspace, config: config)
        results = extracted[:all].map do |type, value|
          engine.call(value, live: false, resolve: false, type_hint: type, record_history: @record)
        end

        results.sort_by! { |r| [-r.score, -r.findings.size, r.target] }
        filtered = filter_results(results)

        attach_to_case(filtered) if @case_key

        render_output(filtered, extracted, total_triaged: results.size)

        if @fail_on
          min_idx = VERDICT_ORDER.index(@fail_on)
          return 1 if results.any? { |r| VERDICT_ORDER.index(r.verdict.to_s) >= min_idx }
        end
        0
      ensure
        @workspace&.close
      end

      private

      def parse_options(argv)
        help_shown = false
        @format = "text"
        @only_hits = false
        @include_private = false
        @record = false

        parser = OptionParser.new do |o|
          o.banner = "Usage: spectre hunt [file ...] [options]"
          o.on("--stdin", "Read raw text/logs from stdin") { @from_stdin = true }
          o.on("--only-hits", "Only show indicators with local feed hits (or allowlist/benign)") { @only_hits = true }
          o.on("--min-verdict VERDICT", VERDICT_ORDER, "Only display results at or above this verdict") { |v| @min_verdict = v }
          o.on("--include-private", "Include private/RFC1918 IP addresses") { @include_private = true }
          o.on("--record", "Save triaged items to triage_history") { @record = true }
          o.on("--case CASE_KEY", "Attach matching results to an incident case") { |v| @case_key = v }
          o.on("--defang", "Defang indicators in output") { @defang = true }
          o.on("--format FORMAT", %w[text json markdown csv html stix sarif], "Output format") { |v| @format = v }
          o.on("--fail-on VERDICT", %w[low suspicious malicious], "Exit 1 if any IOC reaches this verdict") { |v| @fail_on = v }
          o.on("-h", "--help", "Show this help") do
            say(o)
            help_shown = true
          end
        end

        parser.parse!(argv)
        help_shown ? :help : :ok
      end

      def read_input(argv)
        chunks = []
        argv.each do |path|
          error!("file not found: #{path}") unless File.file?(path)
          chunks << File.read(path)
        end
        if @from_stdin || (argv.empty? && !stdin.tty?)
          chunks << stdin.read.to_s
        end
        chunks.join("\n")
      end

      def filter_results(results)
        out = results
        out = out.select { |r| !r.findings.empty? || r.allowlisted? } if @only_hits
        if @min_verdict
          min_idx = VERDICT_ORDER.index(@min_verdict)
          out = out.select { |r| VERDICT_ORDER.index(r.verdict.to_s) >= min_idx }
        end
        out
      end

      def attach_to_case(results)
        results.each do |r|
          workspace.cases.add_item(
            @case_key,
            ioc_type: r.ioc_type,
            value: r.target,
            verdict: r.verdict,
            score: r.score,
            result_hash: r.to_h
          )
        end
      end

      def render_output(results, extracted, total_triaged:)
        case @format
        when "json"
          stdout.print(Report::JsonReport.new(defang: @defang).render_many(results))
        when "markdown"
          stdout.print(Report::MarkdownReport.new(defang: @defang).render_many(results))
        when "csv"
          stdout.print(Report::CsvReport.new(defang: @defang).render_many(results))
        when "html"
          stdout.print(Report::HtmlReport.new(defang: @defang).render_many(results))
        when "stix"
          stdout.print(Report::StixReport.new.render_many(results))
        when "sarif"
          stdout.print(Report::SarifReport.new.render_many(results))
        else
          say("")
          summary = "Extracted #{total_triaged} unique IOC(s): " \
                    "#{extracted[:ips].size} IP, #{extracted[:urls].size} URL, " \
                    "#{extracted[:domains].size} domain, " \
                    "#{extracted[:sha256].size + extracted[:sha1].size + extracted[:md5].size} hash, " \
                    "#{extracted[:cves].size} CVE"
          say(ui.section("Threat Hunt Report"))
          say("  #{theme.paint(summary, :muted)}")
          if results.empty?
            say("")
            say("  #{theme.paint('No matching IOCs for the current filter.', :muted)}")
            say("")
            return
          end
          reporter = Report::TextReport.new(theme: theme, defang: @defang)
          stdout.print(reporter.render_summary(results))
        end
      end
    end
  end
end
