# frozen_string_literal: true

require "test_helper"

class UrlResolverTest < Minitest::Test
  include SpectreTestHelpers

  class StubDns
    attr_reader :queries

    def initialize(records = {}, error: nil)
      @records = records
      @error = error
      @queries = []
    end

    def getaddresses(host)
      @queries << host
      raise @error if @error

      @records.fetch(host, [])
    end
  end

  def test_detects_urls_and_ignores_bare_ips_cidrs_and_garbage
    r = Spectre::Services::UrlResolver.new

    assert r.url?("https://example.com")
    assert r.url?("http://example.com:8080/login?a=1#frag")
    assert r.url?("ftp://files.example.org/pub")
    assert r.url?("https://203.0.113.7/malware.exe")
    assert r.url?("http://[2001:db8::1]:8080/x")
    assert r.url?("example.com/path")
    assert r.url?("sub.example.co.uk")
    assert r.url?("203.0.113.7:8080/test")
    assert r.url?("hxxps://evil[.]example[.]com/drop")
    assert r.url?("hxxp://203[.]0[.]113[.]7/bin")

    refute r.url?("203.0.113.7")
    refute r.url?("2001:db8::1")
    refute r.url?("10.0.0.0/8")
    refute r.url?("2001:db8::/32")
    refute r.url?("nope")
    refute r.url?("not-an-ip")
    refute r.url?("999.1.1.1")
    refute r.url?("")
    refute r.url?("http://")
    refute r.url?("http://bad host/path")
  end

  def test_extracts_hosts_from_various_url_formats
    r = Spectre::Services::UrlResolver.new

    assert_equal "example.com", r.extract_host("HTTPS://Example.COM/Path?x=1")
    assert_equal "example.com", r.extract_host("http://user:pass@example.com:8080/a")
    assert_equal "example.com", r.extract_host("example.com./login")
    assert_equal "evil.example.com", r.extract_host("hxxps://evil[.]example[.]com/payload")
    assert_equal "203.0.113.7", r.extract_host("https://203.0.113.7:443/x")
    assert_equal "2001:db8::1", r.extract_host("http://[2001:db8::1]:8080/x")
    assert_equal "localhost", r.extract_host("http://localhost:3000/test")

    assert_raises(Spectre::InvalidIndicator) { r.extract_host("") }
    assert_raises(Spectre::InvalidIndicator) { r.extract_host("nope") }
    assert_raises(Spectre::InvalidIndicator) { r.extract_host("999.1.1.1") }
    assert_raises(Spectre::InvalidIndicator) { r.extract_host("10.0.0.0/8") }
    assert_raises(Spectre::InvalidIndicator) { r.extract_host("http://") }
  end

  def test_ip_literal_urls_resolve_offline_without_dns
    dns = StubDns.new
    resolver = Spectre::Services::UrlResolver.new(resolver: dns)

    assert_equal "203.0.113.7", resolver.url_to_ip("https://203.0.113.7/malware.exe")
    assert_equal ["203.0.113.7"], resolver.url_to_ips("hxxp://203[.]0[.]113[.]7:8080/x")
    assert_equal "2001:db8::1", resolver.url_to_ip("http://[2001:db8::1]/panel")
    assert_empty dns.queries
  end

  def test_resolves_hostname_preferring_ipv4_first
    dns = StubDns.new({ "example.com" => ["2001:db8::10", "93.184.216.34", "93.184.216.34", "93.184.216.35"] })
    resolver = Spectre::Services::UrlResolver.new(resolver: dns)

    assert_equal "93.184.216.34", resolver.url_to_ip("https://example.com/path")
    assert_equal ["93.184.216.34", "93.184.216.35", "2001:db8::10"],
                 resolver.url_to_ips("https://example.com/path")
    assert_equal %w[example.com example.com], dns.queries
  end

  def test_top_level_spectre_url_to_ip_helpers
    dns = StubDns.new({ "evil.example" => ["203.0.113.42", "2001:db8::42"] })

    assert_equal "203.0.113.42", Spectre.url_to_ip("https://evil.example/c2", resolver: dns)
    assert_equal ["203.0.113.42", "2001:db8::42"], Spectre.url_to_ips("https://evil.example/c2", resolver: dns)
  end

  def test_raises_resolution_error_on_empty_or_failed_dns
    empty_resolver = Spectre::Services::UrlResolver.new(resolver: StubDns.new({}))
    assert_raises(Spectre::ResolutionError) { empty_resolver.url_to_ip("https://nxdomain.invalid") }

    err_resolver = Spectre::Services::UrlResolver.new(
      resolver: StubDns.new(error: Resolv::ResolvTimeout.new("timed out"))
    )
    err = assert_raises(Spectre::ResolutionError) { err_resolver.url_to_ip("https://slow.invalid") }
    assert_includes err.message, "timed out"
  end

  def test_engine_triages_url_and_records_source_url
    with_config do |config|
      ws = open_workspace(config)
      seed(ws, source: hostile_source(key: "feodo"), entries: [entry("203.0.113.7", note: "c2")])

      dns = StubDns.new({ "c2.example.org" => ["203.0.113.7", "203.0.113.8"] })
      url_resolver = Spectre::Services::UrlResolver.new(resolver: dns)
      engine = Spectre::Triage::Engine.new(workspace: ws, config: config, url_resolver: url_resolver)

      result = engine.call("https://c2.example.org/beacon")

      assert_equal "203.0.113.7", result.ip
      assert_equal "https://c2.example.org/beacon", result.source_url
      assert_equal ["203.0.113.7", "203.0.113.8"], result.resolved_ips
      assert_equal Spectre::Models::Verdict.suspicious, result.verdict
      assert(result.warnings.any? { |w| w.include?("203.0.113.8") && w.include?("--all-ips") })

      text = Spectre::Report::TextReport.new(color: false).render(result)
      assert_includes text, "203.0.113.7"
      assert_includes text, "https://c2.example.org/beacon"

      json = JSON.parse(Spectre::Report::JsonReport.new.render(result))
      assert_equal "203.0.113.7", json["ip"]
      assert_equal "https://c2.example.org/beacon", json["source_url"]
      assert_equal ["203.0.113.7", "203.0.113.8"], json["resolved_ips"]

      ws.close
    end
  end

  def test_engine_plain_ip_does_not_call_url_resolver_dns
    with_config do |config|
      ws = open_workspace(config)
      dns = StubDns.new
      url_resolver = Spectre::Services::UrlResolver.new(resolver: dns)
      engine = Spectre::Triage::Engine.new(workspace: ws, config: config, url_resolver: url_resolver)

      result = engine.call("203.0.113.7")
      assert_equal "203.0.113.7", result.ip
      assert_nil result.source_url
      assert_empty dns.queries
      ws.close
    end
  end

  def test_triage_command_with_all_ips_triages_every_resolved_ip
    with_config do |config|
      ws = open_workspace(config)
      seed(ws, source: hostile_source(key: "feodo"), entries: [entry("203.0.113.7", note: "c2")])
      ws.close

      dns = StubDns.new({ "dual.example" => ["203.0.113.7", "203.0.113.8"] })
      url_resolver = Spectre::Services::UrlResolver.new(resolver: dns)
      out = StringIO.new
      err = StringIO.new

      status = Spectre::Commands::Triage.new(
        config: config, stdout: out, stderr: err, url_resolver: url_resolver
      ).run(["https://dual.example/path", "--all-ips", "--format", "json"])

      assert_equal 0, status, err.string
      payload = JSON.parse(out.string)
      assert_equal 2, payload["results"].size
      assert_equal ["203.0.113.7", "203.0.113.8"], payload["results"].map { |r| r["ip"] }
      assert_equal ["https://dual.example/path", "https://dual.example/path"],
                   payload["results"].map { |r| r["source_url"] }
    end
  end

  def test_resolve_cli_command_text_and_json
    with_config do |config|
      dns = StubDns.new({ "multi.example" => ["203.0.113.10", "2001:db8::10"] })
      url_resolver = Spectre::Services::UrlResolver.new(resolver: dns)

      out = StringIO.new
      status = Spectre::Commands::Resolve.new(
        config: config, stdout: out, stderr: StringIO.new, url_resolver: url_resolver
      ).run(["https://multi.example/login"])
      assert_equal 0, status
      assert_equal "203.0.113.10\n", out.string

      out_all = StringIO.new
      status = Spectre::Commands::Resolve.new(
        config: config, stdout: out_all, stderr: StringIO.new, url_resolver: url_resolver
      ).run(["https://multi.example/login", "--all"])
      assert_equal 0, status
      assert_includes out_all.string, "203.0.113.10"
      assert_includes out_all.string, "2001:db8::10"

      out_json = StringIO.new
      status = Spectre::Commands::Resolve.new(
        config: config, stdout: out_json, stderr: StringIO.new, url_resolver: url_resolver
      ).run(["https://multi.example/login", "--format", "json"])
      assert_equal 0, status
      data = JSON.parse(out_json.string)
      assert_equal "203.0.113.10", data["ip"]
      assert_equal ["203.0.113.10", "2001:db8::10"], data["ips"]
      assert_equal "multi.example", data["host"]
    end
  end

  def test_cli_triage_and_resolve_with_ip_literal_url
    Dir.mktmpdir("spectre-url-cli") do |dir|
      out = StringIO.new
      err = StringIO.new
      status = Spectre::Application::Main.new(
        ["--data-dir", dir, "triage", "https://203.0.113.5/malware", "--format", "json"],
        stdout: out, stderr: err
      ).call
      assert_equal 0, status, err.string
      payload = JSON.parse(out.string)
      assert_equal "203.0.113.5", payload["ip"]
      assert_equal "https://203.0.113.5/malware", payload["source_url"]

      out2 = StringIO.new
      err2 = StringIO.new
      status2 = Spectre::Application::Main.new(
        ["--data-dir", dir, "resolve", "https://203.0.113.5:8443/path"],
        stdout: out2, stderr: err2
      ).call
      assert_equal 0, status2, err2.string
      assert_equal "203.0.113.5\n", out2.string
    end
  end

  def test_interactive_mode_accepts_direct_url
    with_config do |config|
      ws = open_workspace(config)
      seed(ws, source: hostile_source(key: "feodo"), entries: [entry("203.0.113.7", note: "c2")])
      ws.close

      out = StringIO.new
      err = StringIO.new
      input = StringIO.new("https://203.0.113.7/beacon\n0\n")

      status = Spectre::Application::Main.new(
        ["--data-dir", config.data_dir, "--no-color", "interactive"],
        stdout: out, stderr: err, stdin: input
      ).call

      assert_equal 0, status, err.string
      assert_includes out.string, "SPECTRE TRIAGE"
      assert_includes out.string, "203.0.113.7"
      assert_includes out.string, "https://203.0.113.7/beacon"
      assert_includes out.string, "SUSPICIOUS"
    end
  end
end
