# frozen_string_literal: true

require "test_helper"

class IrWorkflowsTest < Minitest::Test
  include SpectreTestHelpers

  class StubHttp
    def initialize(responses)
      @responses = responses
      @mutex = Mutex.new
      @calls = []
    end

    attr_reader :calls

    def get(url, **)
      @mutex.synchronize { @calls << url }
      body = @responses.fetch(url)
      Spectre::Services::HttpClient::Response.new(status: 200, body: body, etag: nil, last_modified: nil, not_modified: false)
    end
  end

  def test_cve_and_catalog_commands
    with_config do |config|
      ws = open_workspace(config)
      kev_src = Spectre::Sources::CisaKev.new
      fk = ws.feeds.register(kev_src)
      ws.iocs.replace_for_feed(fk.id, [
        Spectre::Sources::Entry.new(value: "CVE-2024-21762", type: :cve, note: "Fortinet FortiOS: OOB Write [ransomware]"),
        Spectre::Sources::Entry.new(value: "CVE-2024-99999", type: :cve, note: "Acme Router: Command Injection")
      ])
      ws.feeds.record_success(kev_src.key, count: 2)

      cat_src = Spectre::Sources::BertJanpFeeds.new
      fc = ws.feeds.register(cat_src)
      ws.iocs.replace_for_feed(fc.id, [
        Spectre::Sources::Entry.new(value: "https://example.org/phish.txt", type: :feed_catalog, note: "ExampleVendor [Phishing/Active] - Phishing feed")
      ])
      ws.feeds.record_success(cat_src.key, count: 1)
      ws.close

      out = StringIO.new
      assert_equal 0, Spectre.call(["--data-dir", config.data_dir, "cve", "list", "--ransomware", "--format", "json"], stdout: out, stderr: StringIO.new)
      cves = JSON.parse(out.string)
      assert_equal 1, cves["count"]
      assert_equal "CVE-2024-21762", cves["results"].first["indicator"]

      out2 = StringIO.new
      assert_equal 0, Spectre.call(["--data-dir", config.data_dir, "catalog", "search", "Phishing", "--format", "json"], stdout: out2, stderr: StringIO.new)
      cats = JSON.parse(out2.string)
      assert_equal 1, cats["count"]
      assert_equal "https://example.org/phish.txt", cats["feeds"].first["indicator"]
    end
  end

  def test_allowlist_and_custom_feed_import_cli
    with_config do |config|
      # Import local CSV custom feed
      csv_path = File.join(config.data_dir, "internal.csv")
      File.write(csv_path, "indicator,note\n198.51.100.99,Internal honeypot hit\nevil-internal.example,SOC block\n")

      out = StringIO.new
      status = Spectre.call(["--data-dir", config.data_dir, "feeds", "import", "soc_internal", csv_path,
                             "--format", "csv", "--weight", "80"], stdout: out, stderr: StringIO.new)
      assert_equal 0, status
      assert_includes out.string, "2 indicator(s)"

      # Triage hits custom feed!
      out_t = StringIO.new
      assert_equal 0, Spectre.call(["--data-dir", config.data_dir, "triage", "198.51.100.99", "--format", "json"],
                                   stdout: out_t, stderr: StringIO.new)
      t_data = JSON.parse(out_t.string)
      assert_equal "malicious", t_data["verdict"]
      assert_equal ["soc_internal"], t_data["feeds"]

      # Allowlist suppresses it!
      assert_equal 0, Spectre.call(["--data-dir", config.data_dir, "allowlist", "add", "198.51.100.99", "--reason", "Known NAT"],
                                   stdout: StringIO.new, stderr: StringIO.new)
      out_chk = StringIO.new
      assert_equal 0, Spectre.call(["--data-dir", config.data_dir, "allowlist", "check", "198.51.100.99", "--format", "json"],
                                   stdout: out_chk, stderr: StringIO.new)
      assert JSON.parse(out_chk.string)["allowlisted"]

      out_t2 = StringIO.new
      assert_equal 0, Spectre.call(["--data-dir", config.data_dir, "triage", "198.51.100.99", "--format", "json"],
                                   stdout: out_t2, stderr: StringIO.new)
      assert_equal "clean", JSON.parse(out_t2.string)["verdict"]
    end
  end

  def test_case_workspace_lifecycle_and_exports
    with_config do |config|
      ws = open_workspace(config)
      seed(ws, source: hostile_source(key: "feodo", weight: 70), entries: [entry("198.51.100.12", note: "c2")])
      ws.close

      assert_equal 0, Spectre.call(["--data-dir", config.data_dir, "case", "new", "INC-2026-042",
                                    "--title", "Phishing C2", "--severity", "high", "--tags", "phishing,c2"],
                                   stdout: StringIO.new, stderr: StringIO.new)
      assert_equal 0, Spectre.call(["--data-dir", config.data_dir, "case", "add", "INC-2026-042", "198.51.100.12",
                                    "--note", "Beacon host"],
                                   stdout: StringIO.new, stderr: StringIO.new)
      assert_equal 0, Spectre.call(["--data-dir", config.data_dir, "case", "note", "INC-2026-042",
                                    "Isolated host WORKSTATION-07", "--author", "analyst1"],
                                   stdout: StringIO.new, stderr: StringIO.new)

      out_md = StringIO.new
      assert_equal 0, Spectre.call(["--data-dir", config.data_dir, "case", "export", "INC-2026-042",
                                    "--format", "markdown", "--defang"], stdout: out_md, stderr: StringIO.new)
      assert_includes out_md.string, "# Incident Dossier: INC-2026-042"
      assert_includes out_md.string, "198[.]51[.]100[.]12"
      assert_includes out_md.string, "Isolated host WORKSTATION-07"

      out_html = StringIO.new
      assert_equal 0, Spectre.call(["--data-dir", config.data_dir, "case", "export", "INC-2026-042",
                                    "--format", "html"], stdout: out_html, stderr: StringIO.new)
      assert_includes out_html.string, "<!DOCTYPE html>"
      assert_includes out_html.string, "INC-2026-042"

      assert_equal 0, Spectre.call(["--data-dir", config.data_dir, "case", "close", "INC-2026-042"],
                                   stdout: StringIO.new, stderr: StringIO.new)
    end
  end

  def test_watchlist_retrohunt_and_concurrent_sync_alert
    with_config do |config|
      # Watch an initially unknown IP
      assert_equal 0, Spectre.call(["--data-dir", config.data_dir, "watch", "add", "198.51.100.77", "--label", "INC-99"],
                                   stdout: StringIO.new, stderr: StringIO.new)

      # Concurrent sync loads feodo + et_compromised, one of which now includes 198.51.100.77!
      feodo_url = Spectre::Sources::Feodo.url
      et_url = Spectre::Sources::EmergingThreats.url
      stub = StubHttp.new(
        feodo_url => "198.51.100.77\n203.0.113.1\n",
        et_url    => "198.51.100.77\n"
      )

      out = StringIO.new
      cmd = Spectre::Commands::Sync.new(config: config, stdout: out, stderr: StringIO.new, http: stub)
      status = cmd.run(["--source", "feodo,et_compromised", "--concurrency", "2"])
      assert_equal 0, status
      assert_equal 2, stub.calls.size
      assert_includes out.string, "WATCHLIST RETRO-HUNT ALERT"
      assert_includes out.string, "198.51.100.77"
      assert_includes out.string, "malicious"

      # Second retrohunt reports no new escalations
      out2 = StringIO.new
      status2 = Spectre.call(["--data-dir", config.data_dir, "retrohunt", "--fail-on-escalation"],
                             stdout: out2, stderr: StringIO.new)
      assert_equal 0, status2
      assert_includes out2.string, "no escalations"
    end
  end
end
