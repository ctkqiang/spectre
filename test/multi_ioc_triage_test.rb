# frozen_string_literal: true

require "digest"
require "test_helper"

class MultiIocTriageTest < Minitest::Test
  include SpectreTestHelpers

  def seed_iocs(ws, source:, entries:)
    feed = ws.feeds.register(source)
    ws.iocs.replace_for_feed(feed.id, entries)
    ws.feeds.record_success(source.key, count: entries.size)
  end

  def test_ioc_model_parses_all_types_and_refangs
    assert_equal :ip,       Spectre::Models::Ioc.parse("203.0.113.5").type
    assert_equal :cidr,     Spectre::Models::Ioc.parse("203.0.113.0/24").type
    assert_equal :cve,      Spectre::Models::Ioc.parse("cve-2024-12345").type
    assert_equal "CVE-2024-12345", Spectre::Models::Ioc.parse("cve-2024-12345").value
    assert_equal :sha256,   Spectre::Models::Ioc.parse("a" * 64).type
    assert_equal :sha1,     Spectre::Models::Ioc.parse("b" * 40).type
    assert_equal :md5,      Spectre::Models::Ioc.parse("c" * 32).type
    assert_equal :ja3,      Spectre::Models::Ioc.parse("c" * 32, hint: :ja3).type
    assert_equal :uri_path, Spectre::Models::Ioc.parse("/.git/config").type
    assert_equal :url,      Spectre::Models::Ioc.parse("hxxps://evil[.]example[.]com/drop").type
    assert_equal "https://evil.example.com/drop", Spectre::Models::Ioc.parse("hxxps://evil[.]example[.]com/drop").value
    assert_equal :domain,   Spectre::Models::Ioc.parse("sub[.]evil[.]example[.]com").type
    assert_equal "sub.evil.example.com", Spectre::Models::Ioc.parse("sub[.]evil[.]example[.]com").value
    assert_raises(Spectre::InvalidIndicator) { Spectre::Models::Ioc.parse("not-valid") }
  end

  def test_defang_and_refang_round_trip_and_cli
    raw = "Check https://evil.example.com/login and 203.0.113.7 from user@evil.example.com"
    defanged = Spectre::Services::Defang.defang(raw)
    assert_includes defanged, "hxxps://"
    assert_includes defanged, "203[.]0[.]113[.]7"
    assert_includes defanged, "user[@]evil[.]example[.]com"
    assert_equal raw, Spectre::Services::Defang.refang(defanged)

    out = StringIO.new
    status = Spectre.call(["defang", "https://evil.example.com"], stdout: out, stderr: StringIO.new)
    assert_equal 0, status
    assert_includes out.string, "hxxps://evil[.]example[.]com"

    out2 = StringIO.new
    status2 = Spectre.call(["refang", "hxxps://evil[.]example[.]com"], stdout: out2, stderr: StringIO.new)
    assert_equal 0, status2
    assert_equal "https://evil.example.com\n", out2.string
  end

  def test_benign_context_identifies_cloud_cdn_dns_and_scanners
    ctx = Spectre::Services::BenignContext.new

    assert_equal "Cloudflare", ctx.lookup_ip("1.1.1.1")[:provider]
    assert_equal "Cloudflare", ctx.lookup_ip("104.16.10.20")[:provider]
    assert_equal "Google",     ctx.lookup_ip("8.8.8.8")[:provider]
    assert_equal "Censys",     ctx.lookup_ip("167.94.138.42")[:provider]
    assert_equal "Shodan",     ctx.lookup_ip("71.6.135.131")[:provider]
    assert_equal "GitHub",     ctx.lookup_domain("api.github.com")[:provider]
    assert_nil ctx.lookup_ip("203.0.113.99")
  end

  def test_offline_triage_for_domain_subdomain_hash_ja3_cve_uri_path_and_file_hash
    with_config do |config|
      ws = open_workspace(config)

      c2_src   = Spectre::Sources::C2IntelDomains.new
      mb_src   = Spectre::Sources::MalwareBazaarRecent.new
      ja3_src  = Spectre::Sources::SslblJa3.new
      kev_src  = Spectre::Sources::CisaKev.new
      path_src = Spectre::Sources::CarpathianPaths.new

      sha = "a" * 64
      ja3 = "72a589da586844d7f0818ce684948eea"

      seed_iocs(ws, source: c2_src, entries: [Spectre::Sources::Entry.new(value: "evil-c2.example", type: :domain, note: "Cobalt Strike C2")])
      seed_iocs(ws, source: mb_src, entries: [Spectre::Sources::Entry.new(value: sha, type: :sha256, note: "Emotet payload")])
      seed_iocs(ws, source: ja3_src, entries: [Spectre::Sources::Entry.new(value: ja3, type: :ja3, note: "Dridex JA3")])
      seed_iocs(ws, source: kev_src, entries: [Spectre::Sources::Entry.new(value: "CVE-2024-21762", type: :cve, note: "Fortinet FortiOS: Out-of-bounds Write [ransomware]")])
      seed_iocs(ws, source: path_src, entries: [Spectre::Sources::Entry.new(value: "/.git/config", type: :uri_path, score: 500, note: "git · 800 unique IPs")])

      engine = Spectre::Triage::Engine.new(workspace: ws, config: config)

      # Subdomain matches apex domain offline with zero DNS
      r_dom = engine.call("beacon.evil-c2.example", resolve: false)
      assert_equal :domain, r_dom.ioc_type
      assert_equal 1, r_dom.findings.size
      assert_equal Spectre::Models::Verdict.suspicious, r_dom.verdict
      assert(r_dom.attack_techniques.any? { |t| t[:id] == "T1071" })

      # SHA256 hash
      r_sha = engine.call(sha)
      assert_equal :sha256, r_sha.ioc_type
      assert_equal 40, r_sha.score
      assert(r_sha.attack_techniques.any? { |t| t[:id] == "T1204.002" })

      # JA3 auto-matched from 32-char hex
      r_ja3 = engine.call(ja3)
      assert_equal 1, r_ja3.findings.size
      assert_equal "sslbl_ja3", r_ja3.findings.first.feed_key
      assert(r_ja3.attack_techniques.any? { |t| t[:id] == "T1573.002" })

      # CISA KEV CVE with ransomware tag gets escalated score
      r_cve = engine.call("CVE-2024-21762")
      assert_equal :cve, r_cve.ioc_type
      assert_equal Spectre::Models::Verdict.malicious, r_cve.verdict
      assert_equal 75, r_cve.score
      assert(r_cve.attack_techniques.any? { |t| t[:id] == "T1190" })

      # URI path
      r_path = engine.call("/.git/config")
      assert_equal :uri_path, r_path.ioc_type
      assert_equal 1, r_path.findings.size

      # --hash-file hashes local file offline
      sample = File.join(config.data_dir, "sample.bin")
      File.write(sample, "malicious-test-payload")
      sample_sha = Digest::SHA256.hexdigest("malicious-test-payload")
      seed_iocs(ws, source: mb_src, entries: [Spectre::Sources::Entry.new(value: sample_sha, type: :sha256, note: "Test malware")])
      r_file = engine.call_file(sample)
      assert_equal sample_sha, r_file.target
      assert_equal 1, r_file.findings.size
      assert_equal sample_sha, r_file.live_extras.dig("file_hashes", "sha256")

      ws.close
    end
  end

  def test_allowlist_suppresses_score_for_ip_cidr_and_domain_apex
    with_config do |config|
      ws = open_workspace(config)
      seed(ws, source: hostile_source(key: "feodo", weight: 70), entries: [entry("203.0.113.42", note: "fp")])
      ws.allowlist.add("203.0.113.0/24", reason: "Corporate egress")

      engine = Spectre::Triage::Engine.new(workspace: ws, config: config)
      res = engine.call("203.0.113.42")

      assert res.allowlisted?
      assert_equal 0, res.score
      assert_equal Spectre::Models::Verdict.clean, res.verdict
      assert_includes res.reasons.first, "Corporate egress"
      ws.close
    end
  end

  def test_timeline_tracks_triage_history_and_transitions
    with_config do |config|
      ws = open_workspace(config)
      engine = Spectre::Triage::Engine.new(workspace: ws, config: config)

      # First triage: unknown
      engine.call("203.0.113.77")
      # Seed feed and re-triage: suspicious
      seed(ws, source: hostile_source(key: "feodo", weight: 45), entries: [entry("203.0.113.77", note: "new c2")])
      engine.call("203.0.113.77")
      ws.close

      out = StringIO.new
      status = Spectre.call(["--data-dir", config.data_dir, "timeline", "203.0.113.77", "--format", "json"],
                            stdout: out, stderr: StringIO.new)
      assert_equal 0, status
      data = JSON.parse(out.string)
      assert_equal 2, data["triage_snapshots"].size
      assert_equal 1, data["transitions"].size
      assert_equal "unknown -> suspicious", data["transitions"].first["verdict_change"]
      assert_equal ["feodo"], data["transitions"].first["added_feeds"]
    end
  end
end
