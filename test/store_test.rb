# frozen_string_literal: true

require "test_helper"

class StoreTest < Minitest::Test
  include SpectreTestHelpers

  def test_replace_for_feed_is_idempotent_and_removes_stale_entries
    with_config do |config|
      ws = open_workspace(config)
      source = hostile_source
      feed = seed(ws, source: source,
                      entries: [entry("1.1.1.1"), entry("2.2.2.2")])
      assert_equal 1, ws.indicators.find_covering("1.1.1.1").size
      assert_equal 2, ws.indicators.count

      # second sync drops 2.2.2.2
      ws.indicators.replace_for_feed(feed.id, [entry("1.1.1.1")])
      assert_equal 1, ws.indicators.find_covering("1.1.1.1").size
      assert_empty ws.indicators.find_covering("2.2.2.2")

      ws.close
    end
  end

  def test_containment_matches_cidrs_from_multiple_feeds
    with_config do |config|
      ws = open_workspace(config)
      seed(ws, source: hostile_source(key: "net_feed"),
               entries: [entry("10.20.30.0/24")])
      seed(ws, source: hostile_source(key: "ip_feed"),
               entries: [entry("10.20.30.44", score: 9, note: "seen 9 times")])

      rows = ws.indicators.find_covering("10.20.30.44")
      assert_equal 2, rows.size
      assert_equal %w[ip_feed net_feed], rows.map { |r| r["feed_key"] } # weight order
      assert_equal 9, rows.find { |r| r["feed_key"] == "ip_feed" }["raw_score"]

      assert_empty ws.indicators.find_covering("10.20.31.1")
      ws.close
    end
  end

  def test_ipv6_containment
    with_config do |config|
      ws = open_workspace(config)
      seed(ws, source: hostile_source(key: "v6_feed"),
               entries: [entry("2001:db8::/32"), entry("2606:4700::1111")])

      assert_equal 1, ws.indicators.find_covering("2001:db8:abcd::1").size
      assert_equal 1, ws.indicators.find_covering("2606:4700::1111").size
      assert_empty ws.indicators.find_covering("2001:dead::1")
      ws.close
    end
  end

  def test_feed_sync_bookkeeping
    with_config do |config|
      ws = open_workspace(config)
      ws.feeds.register(hostile_source)
      ws.feeds.record_success("test_feed", count: 42, etag: '"abc"')
      feed = ws.feeds.find("test_feed")

      assert_equal 42, feed.last_count
      assert_equal "ok", feed.last_status
      assert_equal '"abc"', feed.etag
      assert_equal 1, feed.total_syncs

      ws.feeds.record_failure("test_feed", "boom")
      feed = ws.feeds.find("test_feed")
      assert_equal "error", feed.last_status
      assert_equal "boom", feed.last_error
      assert_equal 42, feed.last_count

      ws.close
    end
  end

  def test_enrichment_cache_roundtrip
    with_config do |config|
      ws = open_workspace(config)
      ws.enrichment.put("8.8.8.8", ptr: "dns.google", asn: 15169, network: "8.8.8.0/24")
      row = ws.enrichment.get("8.8.8.8")

      assert_equal "dns.google", row["ptr"]
      assert_equal 15169, row["asn"]
      assert row["fetched_at"]
      assert_nil ws.enrichment.get("1.1.1.1")
      ws.close
    end
  end

  def test_empty_cache_probe_is_cheap_and_correct
    with_config do |config|
      ws = open_workspace(config)
      assert_equal false, ws.db.any_row?("indicators")

      seed(ws, source: hostile_source, entries: [entry("1.1.1.1")])
      assert_equal true, ws.db.any_row?("indicators")
      ws.close
    end
  end

  def test_attack_repository_roundtrip
    with_config do |config|
      ws = open_workspace(config)
      ws.attack.replace_all(
        techniques: [
          { id: "attack-pattern--1", name: "Phishing", tactic: "initial-access",
            platform: "Windows", subtechnique: false, description: "d",
            url: "https://attack.mitre.org/techniques/T1566", revoked: false }
        ],
        groups: [{ id: "intrusion-set--1", name: "APT-X", aliases: "BadGuy",
                   description: "d", url: "u" }],
        links: [{ technique_id: "attack-pattern--1", group_id: "intrusion-set--1" }],
        refs: [
          { object_id: "attack-pattern--1", source: "mitre-attack",
            external_id: "T1566", url: "https://attack.mitre.org/techniques/T1566" },
          { object_id: "intrusion-set--1", source: "mitre-attack",
            external_id: "G0001", url: "https://attack.mitre.org/groups/G0001" }
        ]
      )

      assert_equal 1, ws.attack.stats[:techniques]
      found = ws.attack.search("phish")[:techniques]
      assert_equal "Phishing", found.first["name"]
      assert_equal "Phishing", ws.attack.technique("T1566")["name"]
      assert_equal "Phishing", ws.attack.technique("Phish")["name"]
      assert_equal "APT-X", ws.attack.group("G0001")["name"]
      assert_equal "APT-X", ws.attack.group("intrusion-set--1")["name"]
      assert_equal "APT-X", ws.attack.group("APT-X")["name"]
      assert_nil ws.attack.group("G9999")
      assert_equal 1, ws.attack.techniques_for_group("intrusion-set--1").size
      ws.close
    end
  end

  def test_ioc_repository_roundtrip_and_url_lookup
    with_config do |config|
      ws = open_workspace(config)
      src = Spectre::Sources::Registry.build("openphish")
      feed = ws.feeds.register(src)

      count = ws.iocs.replace_for_feed(feed.id, [
        Spectre::Sources::Entry.new(value: "https://Evil.Test/phish", type: :url, note: "openphish"),
        Spectre::Sources::Entry.new(value: "https://Evil.Test/phish", type: :url, note: "openphish"),
        Spectre::Sources::Entry.new(value: "EVIL.TEST", type: :domain, note: "c2"),
        Spectre::Sources::Entry.new(value: "/.env", type: :uri_path, score: 500, note: "env-file")
      ])

      assert_equal 3, count
      assert_equal 3, ws.iocs.count
      assert_equal({ "domain" => 1, "uri_path" => 1, "url" => 1 }, ws.iocs.counts_by_type)
      assert_equal 1, ws.iocs.find("evil.test", type: :domain).size
      assert_equal 2, ws.iocs.find_for_url("https://Evil.Test/phish").size
      assert_equal 2, ws.iocs.find_for_url("https://evil.test/.env").size

      # second sync drops stale IOCs
      ws.iocs.replace_for_feed(feed.id, [
        Spectre::Sources::Entry.new(value: "EVIL.TEST", type: :domain, note: "c2")
      ])
      assert_empty ws.iocs.find("/.env", type: :uri_path)
      ws.close
    end
  end
end
