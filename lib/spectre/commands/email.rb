# frozen_string_literal: true

require "json"
require "optparse"

module Spectre
  module Commands
    # `spectre email <file.eml>` — offline phishing email triage.
    # Parses headers (Received hop IPs, SPF/DKIM/DMARC, From/Reply-To mismatches),
    # body URLs/domains, and attachment cryptographic hashes against the local cache.
    class Email < Base
      def run(argv)
        return 0 if parse_options(argv) == :help
        error!("no email file given. Usage: spectre email <file.eml>") if argv.empty?

        path = argv.first
        error!("file not found: #{path}") unless File.file?(path)

        parsed = Services::EmailParser.new.parse(File.read(path))
        engine = ::Spectre::Triage::Engine.new(workspace: workspace, config: config)

        ioc_results = []
        parsed.hop_ips.each do |ip|
          ioc_results << engine.call(ip, live: false, resolve: false, type_hint: :ip, record_history: false)
        end
        parsed.urls.each do |url|
          ioc_results << engine.call(url, live: false, resolve: false, type_hint: :url, record_history: false)
        end
        parsed.domains.each do |dom|
          ioc_results << engine.call(dom, live: false, resolve: false, type_hint: :domain, record_history: false)
        end
        parsed.attachments.each do |att|
          ioc_results << engine.call(att.sha256, live: false, resolve: false, type_hint: :sha256, record_history: false)
        end

        ioc_results.sort_by! { |r| [-r.score, -r.findings.size] }

        # Aggregate verdict: max IOC score + anomaly bonus
        anomaly_bonus = [parsed.anomalies.size * 15, 45].min
        max_ioc_score = ioc_results.map(&:score).max || 0
        overall_score = [max_ioc_score + anomaly_bonus, 100].min
        overall_verdict = ::Spectre::Triage::Scorer.new.verdict_for(overall_score)
        overall_verdict = Models::Verdict.unknown if overall_score.zero?

        if @case_key
          ioc_results.select { |r| r.score.positive? }.each do |r|
            workspace.cases.add_item(
              @case_key, ioc_type: r.ioc_type, value: r.target,
                         verdict: r.verdict, score: r.score, result_hash: r.to_h,
                         note: "email: #{File.basename(path)}"
            )
          end
        end

        report = {
          file: path,
          verdict: overall_verdict.to_s,
          score: overall_score,
          headers: {
            from: parsed.from,
            reply_to: parsed.reply_to,
            return_path: parsed.return_path,
            to: parsed.to,
            subject: parsed.subject,
            date: parsed.date
          }.compact,
          auth_results: parsed.auth_results,
          anomalies: parsed.anomalies,
          attachments: parsed.attachments.map(&:to_h),
          indicators_checked: ioc_results.size,
          hits: ioc_results.select { |r| !r.findings.empty? }.map(&:to_h)
        }

        if @format == "json"
          stdout.print(JSON.pretty_generate(report) + "\n")
        else
          render_text(report, parsed, ioc_results)
        end

        0
      ensure
        @workspace&.close
      end

      private

      def parse_options(argv)
        help_shown = false
        @format = "text"

        parser = OptionParser.new do |o|
          o.banner = "Usage: spectre email <file.eml> [options]"
          o.on("--format FORMAT", %w[text json], "Output format: text or json") { |v| @format = v }
          o.on("--defang", "Defang indicators in text output") { @defang = true }
          o.on("--case CASE_KEY", "Attach flagged indicators to an incident case") { |v| @case_key = v }
          o.on("-h", "--help", "Show this help") do
            say(o)
            help_shown = true
          end
        end

        parser.parse!(argv)
        help_shown ? :help : :ok
      end

      def fmt(val)
        @defang ? Services::Defang.defang(val.to_s) : val.to_s
      end

      def render_text(report, parsed, ioc_results)
        say("")
        lines = [
          "#{theme.paint('File    :', :muted)} #{theme.paint(report[:file], :bold_white)}",
          "#{theme.paint('Subject :', :muted)} #{parsed.subject || '-'}",
          "#{theme.paint('From    :', :muted)} #{fmt(parsed.from || '-')}",
          "#{theme.paint('Verdict :', :muted)} #{ui.verdict_badge(report[:verdict])}",
          "#{theme.paint('Score   :', :muted)} #{ui.score_bar(report[:score], width: 22, level: report[:verdict])}"
        ]
        border = report[:score] >= 65 ? :red : (report[:score] >= 35 ? :yellow : :cyan)
        say(ui.panel(lines, title: theme.paint("EMAIL PHISHING TRIAGE", :brand),
                            right_title: ui.mode_badge(:offline), border_style: border))

        unless parsed.auth_results.empty?
          say("")
          say(ui.section("Authentication"))
          ui.kv(parsed.auth_results.map { |k, v| [k.to_s.upcase, v] }, indent: 4, label_width: 8).each { |l| say(l) }
        end

        unless parsed.anomalies.empty?
          say("")
          ui.callout(parsed.anomalies, title: "Header Anomalies", style: :warn, indent: 2).each { |l| say(l) }
        end

        unless parsed.attachments.empty?
          say("")
          say(ui.section("Attachments (#{parsed.attachments.size})"))
          rows = parsed.attachments.map do |a|
            [a.filename, a.content_type, ui.format_bytes(a.size), a.sha256]
          end
          ui.table(%w[FILENAME TYPE SIZE SHA256], rows, indent: 4).each { |l| say(l) }
        end

        flagged = ioc_results.select { |r| !r.findings.empty? }
        say("")
        if flagged.empty?
          say("  #{theme.paint("Checked #{ioc_results.size} indicator(s) — no local threat feed hits.", :muted)}")
          say("")
        else
          reporter = Report::TextReport.new(theme: theme, defang: @defang)
          stdout.print(reporter.render_summary(flagged))
        end
      end
    end
  end
end
