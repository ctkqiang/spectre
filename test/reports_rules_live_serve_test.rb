# frozen_string_literal: true

require "openssl"
require "test_helper"

class ReportsRulesLiveServeTest < Minitest::Test
  include SpectreTestHelpers

  def test_all_report_formats_and_defang
    with_config do |config|
      ws = open_workspace(config)
      seed(ws, source: hostile_source(key: "feodo", weight: 70), entries: [entry("198.51.100.55", note: "c2 node")])
      ws.close

      # Markdown + defang
      out_md = StringIO.new
      assert_equal 0, Spectre.call(["--data-dir", config.data_dir, "triage", "198.51.100.55",
                                    "--format", "markdown", "--defang"], stdout: out_md, stderr: StringIO.new)
      assert_includes out_md.string, "198[.]51[.]100[.]55"
      assert_includes out_md.string, "MALICIOUS"

      # CSV
      out_csv = StringIO.new
      assert_equal 0, Spectre.call(["--data-dir", config.data_dir, "triage", "198.51.100.55",
                                    "--format", "csv"], stdout: out_csv, stderr: StringIO.new)
      assert_includes out_csv.string, "target,ioc_type,verdict,score"
      assert_includes out_csv.string, "198.51.100.55,ip,malicious,70"

      # HTML
      out_html = StringIO.new
      assert_equal 0, Spectre.call(["--data-dir", config.data_dir, "triage", "198.51.100.55",
                                    "--format", "html"], stdout: out_html, stderr: StringIO.new)
      assert_includes out_html.string, "<!DOCTYPE html>"
      assert_includes out_html.string, "v-malicious"

      # STIX 2.1
      out_stix = StringIO.new
      assert_equal 0, Spectre.call(["--data-dir", config.data_dir, "triage", "198.51.100.55",
                                    "--format", "stix"], stdout: out_stix, stderr: StringIO.new)
      stix = JSON.parse(out_stix.string)
      assert_equal "bundle", stix["type"]
      assert_equal "2.1", stix["spec_version"]
      assert_equal "[ipv4-addr:value = '198.51.100.55']", stix["objects"].first["pattern"]

      # SARIF 2.1.0
      out_sarif = StringIO.new
      assert_equal 0, Spectre.call(["--data-dir", config.data_dir, "triage", "198.51.100.55",
                                    "--format", "sarif"], stdout: out_sarif, stderr: StringIO.new)
      sarif = JSON.parse(out_sarif.string)
      assert_equal "2.1.0", sarif["version"]
      assert_equal "error", sarif["runs"].first["results"].first["level"]
    end
  end

  def test_rule_exporter_all_seven_formats
    targets = ["198.51.100.55", "evil.example.org", "a" * 64]
    expected_snippets = {
      "sigma"    => "DestinationIp:",
      "yara"     => "hash.sha256(0, filesize)",
      "suricata" => "alert ip any any -> 198.51.100.55 any",
      "spl"      => 'dest_ip="198.51.100.55"',
      "kql"      => "DeviceNetworkEvents",
      "iptables" => "iptables -A INPUT -s 198.51.100.55 -j DROP",
      "nftables" => "table inet spectre_block"
    }

    with_config do |config|
      expected_snippets.each do |fmt, snippet|
        out = StringIO.new
        status = Spectre.call(["--data-dir", config.data_dir, "export-rules", *targets, "--format", fmt],
                              stdout: out, stderr: StringIO.new)
        assert_equal 0, status, "format #{fmt} failed"
        assert_includes out.string, snippet, "format #{fmt} missing #{snippet}"
      end
    end
  end

  def test_expanded_live_enrichment_clients_offline_unit
    # 1. DomainRdapClient
    rdap_http = Struct.new(:body) do
      def get(_url)
        Spectre::Services::HttpClient::Response.new(status: 200, body: body, etag: nil, last_modified: nil, not_modified: false)
      end
    end.new({
      ldhName: "evil.example",
      status: ["client transfer prohibited"],
      events: [{ eventAction: "registration", eventDate: "2025-01-01T00:00:00Z" }],
      nameservers: [{ ldhName: "ns1.evil.example" }],
      entities: [{ roles: ["registrar"], vcardArray: ["vcard", [["fn", {}, "text", "Example Registrar"]]] }]
    }.to_json)

    rdap = Spectre::Services::DomainRdapClient.new(http: rdap_http).lookup("evil.example")
    assert_equal "Example Registrar", rdap["registrar"]
    assert_equal ["ns1.evil.example"], rdap["nameservers"]

    # 2. BgpRpkiClient
    rpki_http = Struct.new(:body) do
      def get(_url)
        Spectre::Services::HttpClient::Response.new(status: 200, body: body, etag: nil, last_modified: nil, not_modified: false)
      end
    end.new({ data: { status: "valid" } }.to_json)

    rpki = Spectre::Services::BgpRpkiClient.new(http: rpki_http).lookup(asn: 13335, prefix: "1.1.1.0/24")
    assert_equal "valid", rpki["state"]
    assert_equal 13335, rpki["asn"]

    # 3. TlsInspector with synthetic X.509 cert
    key = OpenSSL::PKey::RSA.new(1024)
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = 42
    cert.subject = OpenSSL::X509::Name.parse("/CN=evil.example")
    cert.issuer = cert.subject
    cert.public_key = key.public_key
    cert.not_before = Time.now.utc - 60
    cert.not_after = Time.now.utc + 3600
    ef = OpenSSL::X509::ExtensionFactory.new
    ef.subject_certificate = cert
    ef.issuer_certificate = cert
    cert.add_extension(ef.create_extension("subjectAltName", "DNS:evil.example,DNS:www.evil.example", false))
    cert.sign(key, OpenSSL::Digest.new("SHA256"))

    tls = Spectre::Services::TlsInspector.new(connector: ->(_h, _p) { cert }).inspect_host("evil.example")
    assert_includes tls["subject"], "evil.example"
    assert_equal ["evil.example", "www.evil.example"], tls["sans"]
    assert_equal 64, tls["sha256"].length
  end

  def test_doctor_command
    with_config do |config|
      out = StringIO.new
      status = Spectre.call(["--data-dir", config.data_dir, "doctor", "--format", "json"],
                            stdout: out, stderr: StringIO.new)
      assert_equal 0, status
      data = JSON.parse(out.string)
      assert data["healthy"]
      assert(data["checks"].any? { |c| c["name"] == "SQLite Cache" && c["status"] == "ok" })
    end
  end

  def test_serve_http_dispatcher_and_mcp_stdio_protocol
    with_config do |config|
      ws = open_workspace(config)
      seed(ws, source: hostile_source(key: "feodo", weight: 70), entries: [entry("198.51.100.66", note: "c2")])
      ws.close

      # HTTP in-process dispatch tests
      srv = Spectre::Commands::Serve.new(config: config, stdout: StringIO.new, stderr: StringIO.new)
      code, health = srv.dispatch_http_request(method: "GET", path: "/health")
      assert_equal 200, code
      assert_equal "ok", health[:status]

      code2, tri = srv.dispatch_http_request(method: "GET", path: "/triage", query: { "target" => "198.51.100.66" })
      assert_equal 200, code2
      assert_equal "malicious", tri[:verdict]

      code3, hunt = srv.dispatch_http_request(method: "POST", path: "/hunt",
                                              body: { text: "alert 198.51.100.66", only_hits: true }.to_json)
      assert_equal 200, code3
      assert_equal 1, hunt[:results].size

      # Non-loopback refusal without --allow-remote
      err = StringIO.new
      status_bad = Spectre.call(["--data-dir", config.data_dir, "serve", "--host", "0.0.0.0"],
                                stdout: StringIO.new, stderr: err)
      assert_equal 2, status_bad
      assert_includes err.string, "non-loopback"

      # MCP stdio JSON-RPC 2.0 end-to-end test
      mcp_in = StringIO.new([
        { jsonrpc: "2.0", id: 1, method: "initialize", params: {} }.to_json,
        { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }.to_json,
        { jsonrpc: "2.0", id: 3, method: "tools/call",
          params: { name: "spectre_triage", arguments: { target: "198.51.100.66" } } }.to_json,
        { jsonrpc: "2.0", id: 4, method: "tools/call",
          params: { name: "spectre_stats", arguments: {} } }.to_json
      ].join("\n") + "\n")
      mcp_out = StringIO.new

      status_mcp = Spectre.call(["--data-dir", config.data_dir, "serve", "--mcp"],
                                stdout: mcp_out, stderr: StringIO.new, stdin: mcp_in)
      assert_equal 0, status_mcp

      responses = mcp_out.string.lines.map { |l| JSON.parse(l) }
      assert_equal 4, responses.size
      assert_equal "spectre", responses[0].dig("result", "serverInfo", "name")
      tool_names = responses[1].dig("result", "tools").map { |t| t["name"] }
      assert_includes tool_names, "spectre_triage"
      assert_includes tool_names, "spectre_hunt"

      tri_json = JSON.parse(responses[2].dig("result", "content", 0, "text"))
      assert_equal "malicious", tri_json["verdict"]
      assert_equal 70, tri_json["score"]
    end
  end
end
