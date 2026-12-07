# frozen_string_literal: true

require "test_helper"

# Proves the offline-first contract: an offline triage must never open a
# socket, no matter what the cache contains.
class OfflineGuardTest < Minitest::Test
  include SpectreTestHelpers

  def test_http_client_refuses_when_offline
    client = Spectre::Services::HttpClient.new(offline: true)
    assert_raises(Spectre::OfflineError) { client.get("https://example.invalid/x") }
  end

  def test_engine_offline_does_not_touch_the_network
    with_config do |config|
      ws = open_workspace(config)
      seed(ws, source: hostile_source, entries: [entry("203.0.113.7")])

      original = Net::HTTP.method(:start)
      begin
        Net::HTTP.define_singleton_method(:start) do |*args, **kwargs|
          raise "NETWORK ACCESS DURING OFFLINE TRIAGE: #{args.inspect}"
        end

        engine = Spectre::Triage::Engine.new(workspace: ws, config: config)
        result = engine.call("203.0.113.7")

        assert_equal :offline, result.mode
        assert_equal 1, result.findings.size
        assert_equal Spectre::Models::Verdict.suspicious, result.verdict
        assert_equal 40, result.score
        refute_includes result.warnings.join, "NETWORK ACCESS"
      ensure
        Net::HTTP.define_singleton_method(:start, original)
      end
      ws.close
    end
  end

  def test_offline_triage_of_unknown_ip_is_unknown_with_empty_cache_warning
    with_config do |config|
      ws = open_workspace(config)
      engine = Spectre::Triage::Engine.new(workspace: ws, config: config)
      result = engine.call("203.0.113.99")

      assert_equal Spectre::Models::Verdict.unknown, result.verdict
      assert(result.warnings.any? { |w| w.include?("spectre sync") })
      ws.close
    end
  end

  def test_private_ip_is_never_scored
    with_config do |config|
      ws = open_workspace(config)
      seed(ws, source: hostile_source, entries: [entry("192.168.0.0/16")])

      engine = Spectre::Triage::Engine.new(workspace: ws, config: config)
      result = engine.call("192.168.10.10")

      assert result.private?
      assert_equal Spectre::Models::Verdict.unknown, result.verdict
      assert_equal 0, result.score
      assert_empty result.findings
      ws.close
    end
  end

  def test_cidr_target_is_rejected
    with_config do |config|
      ws = open_workspace(config)
      engine = Spectre::Triage::Engine.new(workspace: ws, config: config)
      assert_raises(Spectre::UsageError) { engine.call("10.0.0.0/8") }
      assert_raises(Spectre::InvalidIndicator) { engine.call("nope") }
      ws.close
    end
  end

  def test_missing_mmdb_produces_a_warning_not_a_crash
    with_config do |config|
      ws = open_workspace(config)
      engine = Spectre::Triage::Engine.new(workspace: ws, config: config)
      result = engine.call("203.0.113.7")

      assert(result.warnings.any? { |w| w.include?(".mmdb") })
      ws.close
    end
  end
end
