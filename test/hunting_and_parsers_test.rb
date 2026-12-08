# frozen_string_literal: true

require "digest"
require "test_helper"

class HuntingAndParsersTest < Minitest::Test
  include SpectreTestHelpers

  def test_ioc_extractor_handles_defanged_logs_and_skips_filenames_and_private_ips
    raw = <<~LOG
      2026-12-08 Alert: host 192.168.1.50 connected to hxxps://drop[.]evil-domain[.]org/stage1.exe
      Remote IP 198[.]51[.]100[.]25 downloaded payload.dll (sha256: #{'e' * 64})
      Exploited CVE-2024-3094 via 2001:db8::cafe
    LOG

    ex = Spectre::Services::IocExtractor.new.extract(raw)
    assert_includes ex[:ips], "198.51.100.25"
    assert_includes ex[:ips], "2001:db8::cafe"
    refute_includes ex[:ips], "192.168.1.50"
    assert_includes ex[:urls], "https://drop.evil-domain.org/stage1.exe"
    assert_includes ex[:domains], "drop.evil-domain.org"
    refute_includes ex[:domains], "payload.dll"
    assert_includes ex[:sha256], "e" * 64
    assert_includes ex[:cves], "CVE-2024-3094"
  end

  def test_hunt_command_via_stdin_and_file
    with_config do |config|
      ws = open_workspace(config)
      seed(ws, source: hostile_source(key: "feodo", weight: 70), entries: [entry("198.51.100.25", note: "c2")])
      ws.close

      input = StringIO.new("Firewall block 198[.]51[.]100[.]25 and 203.0.113.99\n")
      out = StringIO.new
      err = StringIO.new
      status = Spectre.call(
        ["--data-dir", config.data_dir, "hunt", "--stdin", "--only-hits", "--format", "json", "--fail-on", "malicious"],
        stdout: out, stderr: err, stdin: input
      )
      assert_equal 1, status, err.string
      data = JSON.parse(out.string)
      assert_equal 1, data["results"].size
      assert_equal "198.51.100.25", data["results"].first["target"]
      assert_equal "malicious", data["results"].first["verdict"]
    end
  end

  def test_sweep_command_cidr_and_asn
    with_config do |config|
      ws = open_workspace(config)
      seed(ws, source: hostile_source(key: "feodo", weight: 45), entries: [
        entry("198.51.100.10", note: "bot1"),
        entry("198.51.100.20", note: "bot2"),
        entry("203.0.113.5", note: "other")
      ])
      ws.enrichment.put_asn("198.51.100.0/24", 64512, "EVIL-NET", "XX")
      ws.close

      out = StringIO.new
      status = Spectre.call(["--data-dir", config.data_dir, "sweep", "198.51.100.0/24", "--format", "json"],
                            stdout: out, stderr: StringIO.new)
      assert_equal 0, status
      data = JSON.parse(out.string)
      assert_equal 2, data["sweeps"].first["matched_indicators"]

      out_asn = StringIO.new
      status_asn = Spectre.call(["--data-dir", config.data_dir, "sweep", "AS64512", "--format", "json"],
                                stdout: out_asn, stderr: StringIO.new)
      assert_equal 0, status_asn
      asn_data = JSON.parse(out_asn.string)
      assert_equal 2, asn_data["sweeps"].first["matched_indicators"]
    end
  end

  def test_email_parser_and_command_detects_phishing_and_malicious_attachment
    payload_bytes = "FAKE_MALWARE_ATTACHMENT"
    payload_b64 = [payload_bytes].pack("m0")
    payload_sha = Digest::SHA256.hexdigest(payload_bytes)

    eml = <<~EML
      From: Security Alert <alert@trusted-bank.com>
      Reply-To: support@phish-harvest.evil
      Return-Path: <bounce@phish-harvest.evil>
      To: victim@corp.example
      Subject: Urgent Account Verification
      Authentication-Results: mx.corp.example; spf=fail; dkim=fail; dmarc=fail
      Received: from mail.phish-harvest.evil (198.51.100.88) by mx.corp.example
      Content-Type: multipart/mixed; boundary="BOUND123"

      --BOUND123
      Content-Type: text/html; charset="utf-8"

      <html><body>Click <a href="https://login.phish-harvest.evil/verify">here</a></body></html>
      --BOUND123
      Content-Type: application/octet-stream; name="invoice.exe"
      Content-Disposition: attachment; filename="invoice.exe"
      Content-Transfer-Encoding: base64

      #{payload_b64}
      --BOUND123--
    EML

    with_config do |config|
      ws = open_workspace(config)
      seed(ws, source: hostile_source(key: "feodo", weight: 45), entries: [entry("198.51.100.88", note: "phish relay")])
      mb_src = Spectre::Sources::MalwareBazaarRecent.new
      feed = ws.feeds.register(mb_src)
      ws.iocs.replace_for_feed(feed.id, [Spectre::Sources::Entry.new(value: payload_sha, type: :sha256, note: "Malicious invoice")])
      ws.feeds.record_success(mb_src.key, count: 1)
      ws.close

      eml_path = File.join(config.data_dir, "phish.eml")
      File.write(eml_path, eml)

      out = StringIO.new
      status = Spectre.call(["--data-dir", config.data_dir, "email", eml_path, "--format", "json"],
                            stdout: out, stderr: StringIO.new)
      assert_equal 0, status
      rep = JSON.parse(out.string)
      assert_equal "malicious", rep["verdict"]
      assert rep["score"] >= 80
      assert_equal "fail", rep.dig("auth_results", "spf")
      assert rep["anomalies"].size >= 3
      assert_equal payload_sha, rep["attachments"].first["sha256"]
      assert_equal 2, rep["hits"].size
    end
  end

  def test_log_command_correlates_zeek_tsv_and_suricata_eve_json
    ja3_bad = "72a589da586844d7f0818ce684948eea"
    zeek_tsv = <<~ZEEK
      #separator \\x09
      #fields\tts\tuid\tid.orig_h\tid.resp_h\tserver_name\tja3
      1700000001\tCabc1\t10.0.0.5\t198.51.100.44\tc2.bad.example\t#{ja3_bad}
      1700000002\tCabc2\t10.0.0.5\t198.51.100.44\tc2.bad.example\t#{ja3_bad}
    ZEEK

    eve_json = [
      { event_type: "tls", src_ip: "10.0.0.5", dest_ip: "198.51.100.44",
        tls: { sni: "c2.bad.example", ja3: { hash: ja3_bad } } },
      { event_type: "http", src_ip: "10.0.0.5", dest_ip: "198.51.100.44",
        http: { hostname: "c2.bad.example", url: "/.git/config?v=1" } }
    ].map(&:to_json).join("\n")

    with_config do |config|
      ws = open_workspace(config)
      seed(ws, source: hostile_source(key: "feodo", weight: 45), entries: [entry("198.51.100.44", note: "c2")])
      ja3_src = Spectre::Sources::SslblJa3.new
      f1 = ws.feeds.register(ja3_src)
      ws.iocs.replace_for_feed(f1.id, [Spectre::Sources::Entry.new(value: ja3_bad, type: :ja3, note: "Malicious JA3")])
      ws.feeds.record_success(ja3_src.key, count: 1)

      path_src = Spectre::Sources::CarpathianPaths.new
      f2 = ws.feeds.register(path_src)
      ws.iocs.replace_for_feed(f2.id, [Spectre::Sources::Entry.new(value: "/.git/config", type: :uri_path, note: "git probe")])
      ws.feeds.record_success(path_src.key, count: 1)
      ws.close

      zeek_path = File.join(config.data_dir, "ssl.log")
      File.write(zeek_path, zeek_tsv)
      out = StringIO.new
      status = Spectre.call(["--data-dir", config.data_dir, "log", zeek_path, "--only-hits", "--format", "json"],
                            stdout: out, stderr: StringIO.new)
      assert_equal 0, status
      zdata = JSON.parse(out.string)
      assert_equal "zeek_tsv", zdata["detected_format"]
      assert_equal 2, zdata["events_parsed"]
      assert_equal 2, zdata["flagged_iocs"]

      eve_path = File.join(config.data_dir, "eve.json")
      File.write(eve_path, eve_json)
      out2 = StringIO.new
      status2 = Spectre.call(["--data-dir", config.data_dir, "log", eve_path, "--only-hits", "--format", "json"],
                             stdout: out2, stderr: StringIO.new)
      assert_equal 0, status2
      edata = JSON.parse(out2.string)
      assert_equal "suricata", edata["detected_format"]
      assert_equal 3, edata["flagged_iocs"]
    end
  end
end
