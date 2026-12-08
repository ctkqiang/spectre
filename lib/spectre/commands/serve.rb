# frozen_string_literal: true

require "json"
require "optparse"
require "socket"
require "uri"

module Spectre
  module Commands
    # `spectre serve [--host 127.0.0.1] [--port 7777]` (offline local HTTP JSON API)
    # `spectre serve --mcp` (offline stdio JSON-RPC 2.0 Model Context Protocol server)
    class Serve < Base
      LOOPBACK_HOSTS = %w[127.0.0.1 localhost ::1].freeze

      MCP_TOOLS = [
        {
          name: "spectre_triage",
          description: "Offline-first IR OSINT triage of an IP, URL, domain, hash (MD5/SHA1/SHA256), JA3, CVE, or URI path.",
          inputSchema: {
            type: "object",
            properties: {
              target: { type: "string", description: "Indicator to triage" },
              type:   { type: "string", description: "Optional explicit IOC type hint" }
            },
            required: ["target"]
          }
        },
        {
          name: "spectre_hunt",
          description: "Extract, refang, and triage all IOCs from raw log text, email, or incident notes offline.",
          inputSchema: {
            type: "object",
            properties: {
              text:      { type: "string", description: "Raw text or log excerpt" },
              only_hits: { type: "boolean", description: "Return only IOCs with local feed hits" }
            },
            required: ["text"]
          }
        },
        {
          name: "spectre_sweep",
          description: "Sweep an IPv4/IPv6 CIDR subnet against the local threat intelligence cache.",
          inputSchema: {
            type: "object",
            properties: {
              cidr: { type: "string", description: "CIDR subnet (e.g. 185.220.101.0/24)" }
            },
            required: ["cidr"]
          }
        },
        {
          name: "spectre_cve",
          description: "Query the local CISA KEV / CVE catalog by CVE ID or keyword.",
          inputSchema: {
            type: "object",
            properties: {
              query: { type: "string", description: "CVE ID or vendor/product keyword" }
            },
            required: ["query"]
          }
        },
        {
          name: "spectre_attack",
          description: "Search the local MITRE ATT&CK knowledge base for techniques or groups.",
          inputSchema: {
            type: "object",
            properties: {
              query: { type: "string", description: "Search term, technique ID, or group name" }
            },
            required: ["query"]
          }
        },
        {
          name: "spectre_stats",
          description: "Return local Spectre cache statistics (feeds, indicators, IOCs, cases, watchlist).",
          inputSchema: { type: "object", properties: {} }
        }
      ].freeze

      def run(argv)
        return 0 if parse_options(argv) == :help

        if @mcp
          run_mcp_stdio
        else
          run_http_server
        end
      ensure
        @workspace&.close
      end

      # Exposed for direct in-process testing without binding a socket.
      def dispatch_http_request(method:, path:, query: {}, body: nil)
        case [method.upcase, path]
        when %w[GET /health]
          [200, { status: "ok", version: Spectre::VERSION, mode: "offline" }]
        when %w[GET /stats]
          [200, workspace.stats]
        when %w[GET /triage]
          target = query["target"]
          return [400, { error: "missing target query parameter" }] if target.nil? || target.empty?

          res = engine.call(target, live: false, resolve: false,
                                    type_hint: query["type"]&.to_sym, record_history: false)
          [200, res.to_h]
        when %w[POST /triage]
          payload = parse_json_body(body)
          targets = Array(payload["targets"] || payload["target"])
          return [400, { error: "missing target(s)" }] if targets.empty?

          results = targets.map { |t| engine.call(t, live: false, resolve: false, record_history: false).to_h }
          [200, { count: results.size, results: results }]
        when %w[POST /hunt]
          payload = parse_json_body(body)
          text = payload["text"].to_s
          extracted = Services::IocExtractor.new.extract(text)
          results = extracted[:all].map { |type, val| engine.call(val, live: false, resolve: false, type_hint: type, record_history: false) }
          results.select! { |r| !r.findings.empty? } if payload["only_hits"]
          results.sort_by! { |r| -r.score }
          [200, { extracted: extracted[:all].size, results: results.map(&:to_h) }]
        when %w[GET /sweep]
          cidr = query["cidr"]
          return [400, { error: "missing cidr parameter" }] if cidr.nil? || cidr.empty?

          rows = workspace.indicators.find_in_cidr(cidr, limit: (query["limit"] || 200).to_i)
          [200, { cidr: cidr, count: rows.size, rows: rows }]
        when %w[GET /cve]
          q = query["q"].to_s
          rows = q.empty? ? workspace.iocs.list_by_type(:cve, limit: 50) : workspace.iocs.search(q, type: :cve, limit: 50)
          [200, { count: rows.size, results: rows }]
        when %w[GET /attack]
          q = query["q"].to_s
          return [200, workspace.attack.stats] if q.empty?

          [200, { query: q, results: workspace.attack.search(q, limit: 25) }]
        when %w[GET /cases]
          [200, { cases: workspace.cases.all }]
        when %w[GET /watch]
          [200, { watchlist: workspace.watchlist.all }]
        when %w[POST /retrohunt]
          [200, Retrohunt.evaluate(workspace: workspace, config: config)]
        else
          if method.upcase == "GET" && path.start_with?("/cases/")
            key = path.sub("/cases/", "")
            rec = workspace.cases.find(key)
            rec ? [200, rec] : [404, { error: "case not found" }]
          else
            [404, { error: "not found: #{method} #{path}" }]
          end
        end
      rescue Spectre::Error => e
        [400, { error: e.message }]
      rescue JSON::ParserError => e
        [400, { error: "invalid JSON body: #{e.message}" }]
      end

      # Exposed for direct testing of MCP JSON-RPC handling.
      def handle_mcp_message(msg)
        id = msg["id"]
        method = msg["method"].to_s
        params = msg["params"] || {}

        case method
        when "initialize"
          jsonrpc_result(id, {
            protocolVersion: "2024-11-05",
            capabilities: { tools: {} },
            serverInfo: { name: "spectre", version: Spectre::VERSION }
          })
        when "notifications/initialized"
          nil
        when "tools/list"
          jsonrpc_result(id, { tools: MCP_TOOLS })
        when "tools/call"
          name = params["name"].to_s
          args = params["arguments"] || {}
          data = execute_mcp_tool(name, args)
          jsonrpc_result(id, {
            content: [{ type: "text", text: JSON.pretty_generate(data) }]
          })
        else
          jsonrpc_error(id, -32_601, "Method not found: #{method}")
        end
      rescue StandardError => e
        jsonrpc_error(msg["id"], -32_000, e.message)
      end

      private

      def parse_options(argv)
        help_shown = false
        @host = "127.0.0.1"
        @port = 7777
        @mcp = false
        @allow_remote = false

        parser = OptionParser.new do |o|
          o.banner = "Usage: spectre serve [options]"
          o.on("--host HOST", "Bind address (default 127.0.0.1)") { |v| @host = v }
          o.on("--port PORT", Integer, "Listen port (default 7777)") { |v| @port = v }
          o.on("--mcp", "Run as an offline stdio MCP (Model Context Protocol) server") { @mcp = true }
          o.on("--allow-remote", "Allow binding to non-loopback interfaces") { @allow_remote = true }
          o.on("-h", "--help", "Show this help") do
            say(o)
            help_shown = true
          end
        end

        parser.parse!(argv)
        help_shown ? :help : :ok
      end

      def engine
        @engine ||= ::Spectre::Triage::Engine.new(workspace: workspace, config: config)
      end

      def run_mcp_stdio
        stdin.each_line do |line|
          s = line.strip
          next if s.empty?

          msg = JSON.parse(s)
          resp = handle_mcp_message(msg)
          next if resp.nil?

          stdout.puts(JSON.generate(resp))
          stdout.flush
        rescue JSON::ParserError => e
          stdout.puts(JSON.generate(jsonrpc_error(nil, -32_700, "Parse error: #{e.message}")))
          stdout.flush
        end
        0
      end

      def run_http_server
        if !@allow_remote && !LOOPBACK_HOSTS.include?(@host)
          error!("refusing to bind to non-loopback host #{@host.inspect} without --allow-remote")
        end

        server = TCPServer.new(@host, @port)
        say("  #{ui.status_badge('listening', :ok)} Spectre offline API on http://#{@host}:#{@port} (Ctrl+C to stop)")

        loop do
          client = server.accept
          handle_http_client(client)
        end
      rescue Interrupt
        say("\n  #{theme.paint('Server stopped.', :muted)}")
        0
      ensure
        server&.close
      end

      def handle_http_client(client)
        request_line = client.gets
        return unless request_line

        method, raw_target, = request_line.strip.split(" ", 3)
        headers = {}
        while (line = client.gets) && line.strip != ""
          k, v = line.split(":", 2)
          headers[k.strip.downcase] = v.to_s.strip if k
        end

        content_length = headers["content-length"].to_i
        body = content_length.positive? ? client.read(content_length) : nil

        uri = URI.parse("http://localhost#{raw_target}")
        query = URI.decode_www_form(uri.query.to_s).to_h

        status, payload = dispatch_http_request(method: method.to_s, path: uri.path, query: query, body: body)
        json_body = JSON.generate(payload)

        client.print("HTTP/1.1 #{status} #{http_reason(status)}\r\n" \
                     "Content-Type: application/json\r\n" \
                     "Content-Length: #{json_body.bytesize}\r\n" \
                     "Connection: close\r\n\r\n#{json_body}")
      rescue StandardError => e
        err_body = JSON.generate(error: e.message)
        client.print("HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\n" \
                     "Content-Length: #{err_body.bytesize}\r\nConnection: close\r\n\r\n#{err_body}") rescue nil
      ensure
        client.close rescue nil
      end

      def execute_mcp_tool(name, args)
        case name
        when "spectre_triage"
          engine.call(args["target"].to_s, live: false, resolve: false,
                                           type_hint: args["type"]&.to_sym, record_history: false).to_h
        when "spectre_hunt"
          extracted = Services::IocExtractor.new.extract(args["text"].to_s)
          results = extracted[:all].map { |t, v| engine.call(v, live: false, resolve: false, type_hint: t, record_history: false) }
          results.select! { |r| !r.findings.empty? } if args["only_hits"]
          results.sort_by! { |r| -r.score }
          { extracted: extracted[:all].size, results: results.map(&:to_h) }
        when "spectre_sweep"
          rows = workspace.indicators.find_in_cidr(args["cidr"].to_s, limit: 200)
          { cidr: args["cidr"], count: rows.size, rows: rows }
        when "spectre_cve"
          rows = workspace.iocs.search(args["query"].to_s, type: :cve, limit: 50)
          { query: args["query"], count: rows.size, results: rows }
        when "spectre_attack"
          { query: args["query"], results: workspace.attack.search(args["query"].to_s, limit: 25) }
        when "spectre_stats"
          workspace.stats
        else
          raise UsageError, "unknown MCP tool #{name.inspect}"
        end
      end

      def parse_json_body(body)
        return {} if body.nil? || body.strip.empty?

        JSON.parse(body)
      end

      def http_reason(code)
        { 200 => "OK", 400 => "Bad Request", 404 => "Not Found", 500 => "Internal Server Error" }.fetch(code, "OK")
      end

      def jsonrpc_result(id, result)
        { jsonrpc: "2.0", id: id, result: result }
      end

      def jsonrpc_error(id, code, message)
        { jsonrpc: "2.0", id: id, error: { code: code, message: message } }
      end
    end
  end
end
