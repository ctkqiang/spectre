# frozen_string_literal: true

require "cgi"
require "csv"
require "json"
require "securerandom"

module Spectre
  module Report
    # GitHub-Flavored Markdown report (ready for Jira, Linear, Slack, or IR tickets).
    class MarkdownReport
      def initialize(defang: false)
        @defang = defang
      end

      def render(result)
        out = []
        out << "# Spectre Triage: `#{fmt(result.target)}`"
        out << ""
        out << "- **Type:** #{result.ioc_type.to_s.upcase}"
        out << "- **Verdict:** **#{result.verdict.to_s.upcase}** (`#{result.score}/100`)"
        out << "- **Mode:** #{result.mode}"
        out << "- **Source URL:** `#{fmt(result.source_url)}`" if result.source_url
        out << "- **Allowlisted:** #{result.allowlisted['reason'] || result.allowlisted['value']}" if result.allowlisted?
        if result.benign_context
          out << "- **Benign Context:** #{result.benign_context[:provider]} — #{result.benign_context[:note]}"
        end
        out << ""

        unless result.reasons.empty?
          out << "## Assessment"
          result.reasons.each { |r| out << "- #{r}" }
          out << ""
        end

        out << "## Cached Feed Hits (#{result.findings.size})"
        if result.findings.empty?
          out << "_No cached feed hits._"
        else
          out << "| Feed | Category | Weight | Raw | Note |"
          out << "| --- | --- | ---: | ---: | --- |"
          result.findings.each do |f|
            out << "| `#{f.feed_key}` | #{f.category} | +#{f.contribution} | #{f.raw_score || '-'} | #{escape_md(f.note || '-')} |"
          end
        end
        out << ""

        unless result.attack_techniques.empty?
          out << "## MITRE ATT&CK Mapping"
          out << "| ID | Technique | Tactic |"
          out << "| --- | --- | --- |"
          result.attack_techniques.each do |t|
            out << "| `#{t[:id]}` | #{t[:name]} | #{t[:tactic]} |"
          end
          out << ""
        end

        out.join("\n")
      end

      def render_many(results)
        out = []
        out << "# Spectre Batch Triage Report (#{results.size} targets)"
        out << ""
        out << "| Target | Type | Verdict | Score | Hits | Feeds |"
        out << "| --- | --- | --- | ---: | ---: | --- |"
        results.each do |r|
          feeds = r.feeds.empty? ? "-" : r.feeds.join(", ")
          out << "| `#{fmt(r.target)}` | #{r.ioc_type} | **#{r.verdict.to_s.upcase}** | #{r.score}/100 | #{r.findings.size} | #{feeds} |"
        end
        out << ""
        out.join("\n")
      end

      private

      def fmt(val)
        @defang ? Services::Defang.defang(val.to_s) : val.to_s
      end

      def escape_md(str)
        str.to_s.gsub("|", "\\|").gsub("\n", " ")
      end
    end

    # RFC4180 CSV report for spreadsheets and SIEM ingestion.
    class CsvReport
      HEADERS = %w[target ioc_type verdict score hits feeds country asn benign_provider allowlisted attack_ids].freeze

      def initialize(defang: false)
        @defang = defang
      end

      def render(result)
        render_many([result])
      end

      def render_many(results)
        CSV.generate do |csv|
          csv << HEADERS
          results.each do |r|
            csv << [
              @defang ? Services::Defang.defang(r.target) : r.target,
              r.ioc_type.to_s,
              r.verdict.to_s,
              r.score,
              r.findings.size,
              r.feeds.join(";"),
              r.geo&.country,
              r.geo&.asn,
              r.benign_context&.dig(:provider),
              r.allowlisted?,
              r.attack_techniques.map { |t| t[:id] }.join(";")
            ]
          end
        end
      end
    end

    # Self-contained dark-mode HTML report (zero external JS/CSS dependencies).
    class HtmlReport
      def initialize(defang: false)
        @defang = defang
      end

      def render(result)
        render_many([result])
      end

      def render_many(results)
        rows = results.map do |r|
          target = @defang ? Services::Defang.defang(r.target) : r.target
          badge = verdict_class(r.verdict)
          feeds = r.feeds.empty? ? "-" : r.feeds.join(", ")
          attack = r.attack_techniques.map { |t| t[:id] }.join(", ")
          ctx = r.allowlisted? ? "ALLOWLISTED" : (r.benign_context ? r.benign_context[:provider] : (r.geo&.country || "-"))
          <<~ROW
            <tr>
              <td><code>#{esc(target)}</code></td>
              <td>#{esc(r.ioc_type.to_s.upcase)}</td>
              <td><span class="badge #{badge}">#{esc(r.verdict.to_s.upcase)}</span></td>
              <td>#{r.score}/100</td>
              <td>#{r.findings.size}</td>
              <td>#{esc(feeds)}</td>
              <td>#{esc(attack.empty? ? '-' : attack)}</td>
              <td>#{esc(ctx)}</td>
            </tr>
          ROW
        end.join("\n")

        <<~HTML
          <!DOCTYPE html>
          <html lang="en">
          <head>
            <meta charset="utf-8">
            <title>Spectre IR OSINT Triage Report</title>
            <style>
              body { font-family: system-ui, -apple-system, sans-serif; background: #0b1120; color: #e2e8f0; margin: 2rem; }
              h1 { color: #38bdf8; margin-bottom: .25rem; }
              .meta { color: #94a3b8; font-size: .9rem; margin-bottom: 1.5rem; }
              table { border-collapse: collapse; width: 100%; background: #111827; border-radius: 8px; overflow: hidden; }
              th, td { border-bottom: 1px solid #1f2937; padding: .65rem .85rem; text-align: left; }
              th { background: #1e293b; color: #cbd5e1; font-size: .8rem; text-transform: uppercase; }
              code { background: #1e293b; padding: .15rem .4rem; border-radius: 4px; color: #f8fafc; }
              .badge { padding: .2rem .55rem; border-radius: 999px; font-weight: 700; font-size: .75rem; }
              .v-malicious { background: #7f1d1d; color: #fecaca; }
              .v-suspicious { background: #78350f; color: #fde68a; }
              .v-low { background: #164e63; color: #a5f3fc; }
              .v-clean { background: #14532d; color: #bbf7d0; }
              .v-unknown { background: #334155; color: #cbd5e1; }
            </style>
          </head>
          <body>
            <h1>Spectre Triage Report</h1>
            <div class="meta">Generated #{Time.now.utc.strftime('%Y-%m-%d %H:%M:%S UTC')} • #{results.size} target(s)</div>
            <table>
              <thead>
                <tr><th>Target</th><th>Type</th><th>Verdict</th><th>Score</th><th>Hits</th><th>Feeds</th><th>ATT&amp;CK</th><th>Context</th></tr>
              </thead>
              <tbody>
                #{rows}
              </tbody>
            </table>
          </body>
          </html>
        HTML
      end

      private

      def esc(val)
        CGI.escapeHTML(val.to_s)
      end

      def verdict_class(verdict)
        "v-#{verdict}"
      end
    end

    # STIX 2.1 bundle export for TIP/SOAR/MISP sharing.
    class StixReport
      def render(result)
        render_many([result])
      end

      def render_many(results)
        now = Time.now.utc.strftime("%Y-%m-%dT%H:%M:%S.000Z")
        objects = results.filter_map { |r| build_indicator_sdo(r, now) }

        bundle = {
          type: "bundle",
          id: "bundle--#{SecureRandom.uuid}",
          spec_version: "2.1",
          objects: objects
        }
        JSON.pretty_generate(bundle) + "\n"
      end

      private

      def build_indicator_sdo(r, now)
        pattern = stix_pattern(r)
        return nil unless pattern

        {
          type: "indicator",
          spec_version: "2.1",
          id: "indicator--#{SecureRandom.uuid}",
          created: now,
          modified: now,
          name: "Spectre #{r.verdict.to_s.upcase}: #{r.target}",
          description: r.reasons.join("; "),
          indicator_types: [stix_indicator_type(r)],
          pattern: pattern,
          pattern_type: "stix",
          valid_from: now,
          confidence: r.score,
          labels: (["spectre", "verdict:#{r.verdict}"] + r.feeds.map { |f| "feed:#{f}" } +
                   r.attack_techniques.map { |t| "attack:#{t[:id]}" }).uniq
        }
      end

      def stix_pattern(r)
        val = r.target.gsub("'", "\\\\'")
        case r.ioc_type
        when :ip
          r.indicator.ipv6? ? "[ipv6-addr:value = '#{val}']" : "[ipv4-addr:value = '#{val}']"
        when :domain   then "[domain-name:value = '#{val}']"
        when :url      then "[url:value = '#{val}']"
        when :sha256   then "[file:hashes.'SHA-256' = '#{val}']"
        when :sha1     then "[file:hashes.'SHA-1' = '#{val}']"
        when :md5      then "[file:hashes.MD5 = '#{val}']"
        when :ja3      then "[network-traffic:extensions.'tls-ext'.ja3 = '#{val}']"
        when :cve      then "[vulnerability:name = '#{val}']"
        when :uri_path then "[url:value MATCHES '#{val}']"
        else                "[x-spectre:value = '#{val}']"
        end
      end

      def stix_indicator_type(r)
        case r.verdict.to_sym
        when :malicious  then "malicious-activity"
        when :suspicious then "anomalous-activity"
        when :clean      then "benign"
        else                  "unknown"
        end
      end
    end

    # SARIF v2.1.0 report for CI/CD security gates & GitHub Code Scanning.
    class SarifReport
      def render(result)
        render_many([result])
      end

      def render_many(results)
        sarif_results = results.select { |r| r.score.positive? || r.verdict.to_sym == :malicious }.map do |r|
          {
            ruleId: "SPECTRE-#{r.ioc_type.to_s.upcase}",
            level: sarif_level(r.verdict),
            message: {
              text: "#{r.target} (#{r.ioc_type}) triaged as #{r.verdict.to_s.upcase} " \
                    "(#{r.score}/100) via #{r.feeds.join(', ')}"
            },
            properties: {
              target: r.target,
              ioc_type: r.ioc_type.to_s,
              verdict: r.verdict.to_s,
              score: r.score,
              feeds: r.feeds,
              attack_techniques: r.attack_techniques.map { |t| t[:id] }
            }
          }
        end

        doc = {
          "$schema" => "https://json.schemastore.org/sarif-2.1.0.json",
          "version" => "2.1.0",
          "runs" => [
            {
              "tool" => {
                "driver" => {
                  "name" => "Spectre",
                  "version" => Spectre::VERSION,
                  "informationUri" => "https://github.com/spectre-ir/spectre"
                }
              },
              "results" => sarif_results
            }
          ]
        }
        JSON.pretty_generate(doc) + "\n"
      end

      private

      def sarif_level(verdict)
        case verdict.to_sym
        when :malicious  then "error"
        when :suspicious then "warning"
        else                  "note"
        end
      end
    end
  end
end
