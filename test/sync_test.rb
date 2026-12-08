# frozen_string_literal: true

require "test_helper"

# sync is driven through an injected transport: no socket is opened here.
class SyncTest < Minitest::Test
  include SpectreTestHelpers

  class StubHttp
    attr_reader :requests

    def initialize(bodies)
      @bodies = bodies
      @requests = []
    end

    def get(url, etag: nil, last_modified: nil)
      @requests << url
      body = @bodies.fetch(url) { raise "unexpected URL #{url}" }
      Spectre::Services::HttpClient::Response.new(
        body: body, status: 200, etag: '"v1"', last_modified: nil, not_modified: false
      )
    end
  end

  def run_sync(config, bodies, *argv)
    out = StringIO.new
    err = StringIO.new
    http = StubHttp.new(bodies)
    status = Spectre::Commands::Sync.new(config: config, stdout: out, stderr: err,
                                         http: http).run(argv)
    [status, out.string, err.string, http]
  end

  def test_sync_stores_parsed_indicators_and_records_success
    with_config do |config|
      url = Spectre::Sources::Registry.build("feodo").url
      status, out, _err, http = run_sync(config, { url => "1.2.3.4\n5.6.7.8\n" },
                                         "--source", "feodo")

      assert_equal 0, status
      assert_includes out, "2 indicators"
      assert_equal [url], http.requests

      ws = open_workspace(config)
      feed = ws.feeds.find("feodo")
      assert_equal 2, feed.last_count
      assert_equal "ok", feed.last_status
      assert_equal '"v1"', feed.etag
      assert_equal 1, ws.indicators.find_covering("1.2.3.4").size
      ws.close
    end
  end

  def test_block_page_does_not_wipe_the_existing_cache
    with_config do |config|
      url = Spectre::Sources::Registry.build("feodo").url
      run_sync(config, { url => "1.2.3.4\n5.6.7.8\n" }, "--source", "feodo")

      # upstream starts returning an HTML block page with HTTP 200
      status, out, _err, = run_sync(config, { url => "<html>Access denied</html>\n" },
                                    "--source", "feodo")

      assert_equal 1, status
      assert_includes out, "FAILED"

      ws = open_workspace(config)
      feed = ws.feeds.find("feodo")
      assert_equal "error", feed.last_status
      assert_includes feed.last_error, "block page"
      assert_equal 2, feed.last_count, "previous count must be preserved"
      assert_equal 2, ws.indicators.count, "previously cached indicators must survive a bad sync"
      assert_equal 1, ws.indicators.find_covering("1.2.3.4").size
      ws.close
    end
  end

  def test_unknown_source_is_a_usage_error
    with_config do |config|
      error = assert_raises(Spectre::UsageError) do
        run_sync(config, {}, "--source", "nope")
      end
      assert_includes error.message, "unknown source"
    end
  end

  def test_list_lists_every_source
    with_config do |config|
      status, out, = run_sync(config, {}, "--list")
      assert_equal 0, status
      assert_includes out, "feodo"
      assert_includes out, "mitre_attack"
      refute File.exist?(config.db_path), "--list must not create the cache"
    end
  end

  def test_source_and_all_are_mutually_exclusive
    with_config do |config|
      error = assert_raises(Spectre::UsageError) do
        run_sync(config, {}, "--source", "feodo", "--all")
      end
      assert_includes error.message, "mutually exclusive"
    end
  end

  def test_sync_multi_type_feed_splits_ips_and_iocs_into_respective_tables
    with_config do |config|
      url = Spectre::Sources::Registry.build("c2intel_30d").url
      body = "#domain,ioc,uri_path,ip\nevil.c2.test,Cobalt Strike C2,/beacon,203.0.113.44\n"

      status, out, _err, = run_sync(config, { url => body }, "--source", "c2intel_30d")
      assert_equal 0, status
      assert_includes out, "3 indicators (1 IP, 2 IOC)"

      ws = open_workspace(config)
      assert_equal 1, ws.indicators.find_covering("203.0.113.44").size
      assert_equal 1, ws.iocs.find("evil.c2.test", type: :domain).size
      assert_equal 1, ws.iocs.find("https://evil.c2.test/beacon", type: :url).size
      ws.close
    end
  end

  def test_sync_non_ip_feed_stores_iocs_and_correlates_in_url_triage
    with_config do |config|
      url = Spectre::Sources::Registry.build("openphish").url
      body = "https://phish.example.org/login\n"

      status, out, _err, = run_sync(config, { url => body }, "--source", "openphish")
      assert_equal 0, status
      assert_includes out, "1 indicators"

      ws = open_workspace(config)
      assert_equal 1, ws.iocs.count
      assert_equal 1, ws.iocs.find_for_url("https://phish.example.org/login").size

      stub_dns = Object.new
      stub_dns.define_singleton_method(:getaddresses) { |_h| ["203.0.113.9"] }
      resolver = Spectre::Services::UrlResolver.new(resolver: stub_dns)
      engine = Spectre::Triage::Engine.new(workspace: ws, config: config, url_resolver: resolver)
      result = engine.call("https://phish.example.org/login")

      assert_equal Spectre::Models::Verdict.suspicious, result.verdict
      assert_equal 40, result.score
      assert_equal ["openphish"], result.feeds
      ws.close
    end
  end

  def test_group_sync_selects_category_sources
    with_config do |config|
      bodies = Spectre::Sources::Registry.by_group("Master Feed Directories").each_with_object({}) do |klass, out|
        out[klass.url] = "Vendor;Description;Category;Url;FeedStatus\nTest;Desc;IP;https://example.org/feed.txt;Active\n"
      end

      status, out, _err, http = run_sync(config, bodies, "--group", "Master Feed Directories")
      assert_equal 0, status
      assert_equal 2, http.requests.size
      assert_includes out, "bertjanp_feeds"
      assert_includes out, "kraloveckey_feeds"
    end
  end
end
