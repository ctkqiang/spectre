# frozen_string_literal: true

require "cgi"
require "json"
require "optparse"

module Spectre
  module Commands
    # `spectre case new|list|show|add|note|tag|status|close|delete|export`
    class Case < Base
      def run(argv)
        return 0 if parse_options(argv) == :help

        action = argv.shift || "list"
        case action.downcase
        when "new", "create" then create_case(argv)
        when "list"          then list_cases
        when "show"          then show_case(argv)
        when "add"           then add_items(argv)
        when "note"          then add_note(argv)
        when "tag"           then add_tags(argv)
        when "status"        then set_status(argv)
        when "close"         then close_case(argv)
        when "delete", "rm"  then delete_case(argv)
        when "export"        then export_case(argv)
        else
          error!("unknown case action #{action.inspect} (new|list|show|add|note|tag|status|close|delete|export)")
        end
      ensure
        @workspace&.close
      end

      private

      def parse_options(argv)
        help_shown = false
        @severity = "medium"
        @format = "text"
        @tags = []

        parser = OptionParser.new do |o|
          o.banner = "Usage: spectre case <action> [args] [options]"
          o.on("--title TEXT", "Case title (for `new`)") { |v| @title = v }
          o.on("--severity LEVEL", %w[low medium high critical], "Case severity (default medium)") { |v| @severity = v }
          o.on("--desc TEXT", "Case description") { |v| @desc = v }
          o.on("--tags LIST", "Comma-separated tags") { |v| @tags = v.split(",").map(&:strip) }
          o.on("--status STATUS", "Filter status for `list`") { |v| @filter_status = v }
          o.on("--note TEXT", "Note for added indicator") { |v| @item_note = v }
          o.on("--author NAME", "Author for case notes") { |v| @author = v }
          o.on("--defang", "Defang indicators in exported dossier") { @defang = true }
          o.on("--format FORMAT", %w[text json markdown html], "Output format") { |v| @format = v }
          o.on("-h", "--help", "Show this help") do
            say(o)
            help_shown = true
          end
        end

        parser.parse!(argv)
        help_shown ? :help : :ok
      end

      def create_case(argv)
        key = argv.shift
        error!("usage: spectre case new <CASE-KEY> --title \"...\"") unless key

        title = @title || argv.join(" ").strip
        error!("missing title. Pass --title \"...\"") if title.empty?

        rec = workspace.cases.create(case_key: key, title: title, severity: @severity,
                                     description: @desc, tags: @tags)
        say("  #{ui.status_badge('created', :ok)} #{rec['case_key']} — #{rec['title']} [#{rec['severity']}]")
        0
      end

      def list_cases
        rows = workspace.cases.all(status: @filter_status)
        if @format == "json"
          stdout.print(JSON.pretty_generate(count: rows.size, cases: rows) + "\n")
          return 0
        end

        say("")
        say(ui.section("Incident Cases (#{rows.size})"))
        say("")
        if rows.empty?
          say("  #{theme.paint('No cases yet. Create one with `spectre case new INC-001 --title "..."`.', :muted)}")
          say("")
          return 0
        end

        table_rows = rows.map do |c|
          [
            theme.paint(c["case_key"], :bold_white),
            c["title"],
            c["status"],
            c["severity"].upcase,
            c["item_count"].to_s,
            c["note_count"].to_s,
            theme.paint(c["updated_at"].to_s, :muted)
          ]
        end
        ui.table(%w[CASE TITLE STATUS SEVERITY IOCS NOTES UPDATED], table_rows,
                 align: %i[left left left left right right left], indent: 2).each { |l| say(l) }
        say("")
        0
      end

      def show_case(argv)
        key = argv.shift
        error!("usage: spectre case show <CASE-KEY>") unless key

        rec = workspace.cases.find(key) || error!("unknown case #{key.inspect}")
        if @format == "json"
          stdout.print(JSON.pretty_generate(rec) + "\n")
          return 0
        end

        say("")
        lines = [
          "#{theme.paint('Case     :', :muted)} #{theme.paint(rec['case_key'], :bold_white)}",
          "#{theme.paint('Title    :', :muted)} #{rec['title']}",
          "#{theme.paint('Status   :', :muted)} #{rec['status']}  •  #{theme.paint('Severity:', :muted)} #{rec['severity'].upcase}",
          "#{theme.paint('Tags     :', :muted)} #{rec['tags_list'].empty? ? '-' : rec['tags_list'].join(', ')}",
          "#{theme.paint('Updated  :', :muted)} #{rec['updated_at']}"
        ]
        lines << "#{theme.paint('Summary  :', :muted)} #{rec['description']}" if rec["description"]
        say(ui.panel(lines, title: theme.paint("INCIDENT CASE", :brand), border_style: :accent))

        say("")
        say(ui.section("Indicators (#{rec['items'].size})"))
        if rec["items"].empty?
          say("    #{theme.paint('No indicators attached yet.', :muted)}")
        else
          rows = rec["items"].map do |it|
            val = @defang ? Services::Defang.defang(it["value"]) : it["value"]
            [
              theme.paint(val, :bold_white),
              theme.paint(it["ioc_type"].upcase, :cyan),
              ui.verdict_badge(it["verdict"] || "unknown"),
              "#{it['score']}/100",
              it["note"] || "-"
            ]
          end
          say("")
          ui.table(%w[INDICATOR TYPE VERDICT SCORE NOTE], rows, indent: 4).each { |l| say(l) }
        end

        unless rec["notes"].empty?
          say("")
          say(ui.section("Analyst Notes (#{rec['notes'].size})"))
          rec["notes"].each do |n|
            who = n["author"] ? " (#{n['author']})" : ""
            say("    #{theme.paint(n['created_at'], :muted)}#{who}: #{n['body']}")
          end
        end
        say("")
        0
      end

      def add_items(argv)
        key = argv.shift
        error!("usage: spectre case add <CASE-KEY> <target> [...]") unless key && argv.any?

        engine = ::Spectre::Triage::Engine.new(workspace: workspace, config: config)
        argv.each do |target|
          res = engine.call(target, live: false, resolve: false, record_history: true)
          workspace.cases.add_item(
            key,
            ioc_type: res.ioc_type,
            value: res.target,
            verdict: res.verdict,
            score: res.score,
            result_hash: res.to_h,
            note: @item_note
          )
          say("  #{ui.status_badge('attached', :ok)} #{res.target} [#{res.verdict} #{res.score}/100] -> #{key}")
        end
        0
      end

      def add_note(argv)
        key = argv.shift
        body = argv.join(" ").strip
        error!("usage: spectre case note <CASE-KEY> \"note text\"") if key.nil? || body.empty?

        workspace.cases.add_note(key, body: body, author: @author)
        say("  #{ui.status_badge('noted', :ok)} added note to #{key}")
        0
      end

      def add_tags(argv)
        key = argv.shift
        tags = argv.flat_map { |a| a.split(",") }.map(&:strip).reject(&:empty?)
        error!("usage: spectre case tag <CASE-KEY> tag1,tag2") if key.nil? || tags.empty?

        rec = workspace.cases.add_tags(key, tags)
        say("  #{ui.status_badge('tagged', :ok)} #{key}: #{rec['tags_list'].join(', ')}")
        0
      end

      def set_status(argv)
        key = argv.shift
        status = argv.shift
        error!("usage: spectre case status <CASE-KEY> <open|investigating|contained|closed>") unless key && status

        rec = workspace.cases.update_status(key, status)
        say("  #{ui.status_badge(rec['status'], :ok)} #{key}")
        0
      end

      def close_case(argv)
        key = argv.shift
        error!("usage: spectre case close <CASE-KEY>") unless key

        workspace.cases.update_status(key, "closed")
        say("  #{ui.status_badge('closed', :ok)} #{key}")
        0
      end

      def delete_case(argv)
        key = argv.shift
        error!("usage: spectre case delete <CASE-KEY>") unless key

        workspace.cases.delete(key)
        say("  #{ui.status_badge('deleted', :ok)} #{key}")
        0
      end

      def export_case(argv)
        key = argv.shift
        error!("usage: spectre case export <CASE-KEY> [--format markdown|json|html]") unless key

        rec = workspace.cases.find(key) || error!("unknown case #{key.inspect}")
        fmt_val = ->(s) { @defang ? Services::Defang.defang(s.to_s) : s.to_s }

        case @format
        when "json"
          stdout.print(JSON.pretty_generate(rec) + "\n")
        when "html"
          stdout.print(render_case_html(rec, fmt_val))
        else
          stdout.print(render_case_markdown(rec, fmt_val))
        end
        0
      end

      def render_case_markdown(rec, fmt_val)
        out = []
        out << "# Incident Dossier: #{rec['case_key']} — #{rec['title']}"
        out << ""
        out << "- **Status:** #{rec['status']}"
        out << "- **Severity:** #{rec['severity'].upcase}"
        out << "- **Tags:** #{rec['tags_list'].empty? ? 'none' : rec['tags_list'].join(', ')}"
        out << "- **Created:** #{rec['created_at']} UTC"
        out << "- **Updated:** #{rec['updated_at']} UTC"
        out << "- **Description:** #{rec['description']}" if rec["description"]
        out << ""
        out << "## Indicators (#{rec['items'].size})"
        out << ""
        if rec["items"].empty?
          out << "_No indicators attached._"
        else
          out << "| Indicator | Type | Verdict | Score | Note |"
          out << "| --- | --- | --- | ---: | --- |"
          rec["items"].each do |it|
            out << "| `#{fmt_val.call(it['value'])}` | #{it['ioc_type']} | **#{it['verdict']}** | #{it['score']}/100 | #{it['note'] || '-'} |"
          end
        end
        out << ""
        out << "## Analyst Notes (#{rec['notes'].size})"
        out << ""
        if rec["notes"].empty?
          out << "_No analyst notes._"
        else
          rec["notes"].each do |n|
            who = n["author"] ? " (**#{n['author']}**)" : ""
            out << "- `#{n['created_at']}`#{who}: #{n['body']}"
          end
        end
        out << ""
        out.join("\n")
      end

      def render_case_html(rec, fmt_val)
        esc = ->(s) { CGI.escapeHTML(s.to_s) }
        rows = rec["items"].map do |it|
          "<tr><td><code>#{esc.call(fmt_val.call(it['value']))}</code></td>" \
            "<td>#{esc.call(it['ioc_type'])}</td><td>#{esc.call(it['verdict'])}</td>" \
            "<td>#{it['score']}/100</td><td>#{esc.call(it['note'] || '-')}</td></tr>"
        end.join("\n")
        notes = rec["notes"].map do |n|
          "<li><small>#{esc.call(n['created_at'])}</small> #{esc.call(n['body'])}</li>"
        end.join("\n")

        <<~HTML
          <!DOCTYPE html>
          <html lang="en"><head><meta charset="utf-8"><title>#{esc.call(rec['case_key'])} — Spectre Dossier</title>
          <style>body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;margin:2rem;line-height:1.5}
          h1,h2{color:#38bdf8}table{border-collapse:collapse;width:100%;margin:1rem 0}
          th,td{border:1px solid #334155;padding:.5rem .75rem;text-align:left}th{background:#1e293b}
          code{background:#1e293b;padding:.15rem .35rem;border-radius:4px}</style></head>
          <body>
          <h1>#{esc.call(rec['case_key'])} — #{esc.call(rec['title'])}</h1>
          <p><strong>Status:</strong> #{esc.call(rec['status'])} | <strong>Severity:</strong> #{esc.call(rec['severity'].upcase)} | <strong>Tags:</strong> #{esc.call(rec['tags_list'].join(', '))}</p>
          <h2>Indicators (#{rec['items'].size})</h2>
          <table><thead><tr><th>Indicator</th><th>Type</th><th>Verdict</th><th>Score</th><th>Note</th></tr></thead><tbody>#{rows}</tbody></table>
          <h2>Analyst Notes (#{rec['notes'].size})</h2>
          <ul>#{notes}</ul>
          </body></html>
        HTML
      end
    end
  end
end
