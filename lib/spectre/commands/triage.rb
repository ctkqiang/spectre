# frozen_string_literal: true

require "optparse"

module Spectre
  module Commands
    # `spectre triage <target> [...]` — offline-first multi-IOC triage.
    # Supports IPv4/IPv6, URLs, domains, hashes (MD5/SHA1/SHA256), JA3, CVEs,
    # URI paths, and local file hashing (`--hash-file`).
    class Triage < Base
      VERDICT_ORDER = %w[unknown clean low suspicious malicious].freeze
      FORMATS = %w[text json markdown csv html stix sarif].freeze

      def initialize(url_resolver: nil, **kwargs)
        super(**kwargs)
        @url_resolver = url_resolver || Services::UrlResolver.new
        @resolve = :auto
      end

      def run(argv)
        return 0 if parse_options(argv) == :help

        targets = collect_targets(argv)
        if targets.empty? && @hash_files.nil?
          error!("no target given. Usage: spectre triage <ip|url|domain|hash|ja3|cve> [--live]")
        end

        engine = ::Spectre::Triage::Engine.new(
          workspace: workspace,
          config: config,
          url_resolver: @url_resolver
        )
        reporter = build_reporter
        results = triage_targets(engine, targets)
        attach_to_case(results) if @case_key

        render_results(reporter, results)

        results.map { |result| exit_code_for(result) }.max || 0
      rescue InvalidIndicator => e
        error!(e.message)
      ensure
        @workspace&.close
      end

      private

      def triage_targets(engine, targets)
        results = []

        Array(@hash_files).each do |path|
          results << engine.call_file(path, live: @live)
        end

        targets.each do |target|
          if @all_ips && @resolve != false && @url_resolver.url?(target)
            ips = @url_resolver.resolve_all(target)
            ips.each do |ip|
              results << engine.call(ip, live: @live, refresh: @refresh,
                                         source_url: target.to_s.strip, resolved_ips: ips)
            end
          else
            results << engine.call(target, live: @live, refresh: @refresh,
                                           resolve: @resolve, type_hint: @type_hint)
          end
        end

        results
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

      def render_results(reporter, results)
        if !reporter.is_a?(Report::TextReport)
          payload = results.size == 1 && reporter.respond_to?(:render) ? reporter.render(results.first) : reporter.render_many(results)
          stdout.print(payload)
          return
        end

        if @compact
          stdout.print(reporter.render_summary(results))
        else
          results.each { |result| stdout.print(reporter.render(result)) }
          stdout.print(reporter.render_summary(results)) if results.size > 1
        end
      end

      def parse_options(argv)
        help_shown = false
        parser = OptionParser.new do |o|
          o.banner = "Usage: spectre triage <target> [options]"
          o.on("--live", "Allow network enrichment (RDAP, PTR, ASN, DNS, TLS, RPKI)") { @live = true }
          o.on("--refresh", "Force fresh live lookups even if cached (implies --live)") do
            @live = true
            @refresh = true
          end
          o.on("--all-ips", "When given a URL, triage every resolved IP address") { @all_ips = true }
          o.on("--no-resolve", "Do not resolve URLs/domains via DNS (strict offline IOC lookup)") { @resolve = false }
          o.on("--resolve", "Force DNS resolution for domains/URLs") { @resolve = true }
          o.on("--type TYPE", "Explicit IOC type hint (ip, domain, url, sha256, sha1, md5, ja3, cve, uri_path)") do |v|
            @type_hint = v.to_sym
          end
          o.on("--hash-file PATH", "Hash a local file (MD5/SHA1/SHA256) and triage offline") do |v|
            (@hash_files ||= []) << v
          end
          o.on("--case CASE_KEY", "Attach triage results to an existing incident case") { |v| @case_key = v }
          o.on("--defang", "Defang indicators in rendered output") { @defang = true }
          o.on("--format FORMAT", FORMATS, "Output format: #{FORMATS.join(', ')}") do |v|
            @format = v
          end
          o.on("-c", "--compact", "Show a compact summary table (great for bulk targets)") { @compact = true }
          o.on("--file PATH", "Read targets (one per line) from a file") { |v| @file = v }
          o.on("--stdin", "Read targets (one per line) from stdin") { @from_stdin = true }
          o.on("--fail-on VERDICT", %w[low suspicious malicious],
               "Exit 1 when the verdict reaches this level") { |v| @fail_on = v }
          o.on("--no-color", "Disable ANSI colours") { @no_color = true }
          o.on("--color", "Force ANSI colours") { @force_color = true }
          o.on("-h", "--help", "Show this help") do
            say(o)
            help_shown = true
          end
        end

        parser.parse!(argv)
        help_shown ? :help : :ok
      end

      def collect_targets(argv)
        targets = argv.dup
        if @file
          error!("cannot combine --file with inline targets") unless targets.empty?
          error!("cannot read #{@file}") unless File.file?(@file)

          targets = File.readlines(@file, chomp: true)
                        .map { |l| l.sub(/#.*/, "").strip }
                        .reject(&:empty?)
        elsif @from_stdin
          targets.concat(
            stdin.readlines(chomp: true)
                 .map { |l| l.sub(/#.*/, "").strip }
                 .reject(&:empty?)
          )
        end
        targets
      end

      def build_reporter
        case @format
        when "json"     then Report::JsonReport.new(defang: @defang)
        when "markdown" then Report::MarkdownReport.new(defang: @defang)
        when "csv"      then Report::CsvReport.new(defang: @defang)
        when "html"     then Report::HtmlReport.new(defang: @defang)
        when "stix"     then Report::StixReport.new
        when "sarif"    then Report::SarifReport.new
        else
          color_pref = if @no_color
                         false
                       elsif @force_color
                         true
                       else
                         options[:color]
                       end
          report_theme = UI::Theme.new(io: stdout, color: color_pref)
          Report::TextReport.new(theme: report_theme, defang: @defang)
        end
      end

      def exit_code_for(result)
        return 0 unless @fail_on

        VERDICT_ORDER.index(result.verdict.to_s) >= VERDICT_ORDER.index(@fail_on) ? 1 : 0
      end
    end
  end
end
