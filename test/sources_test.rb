# frozen_string_literal: true

require "test_helper"

class SourcesTest < Minitest::Test
  FEODO_BODY = <<~BODY
    ################################################################
    # abuse.ch Feodo Tracker Botnet C2 IP Blocklist (IPs only)     #
    ################################################################
    # fields: dst_ip
    1.2.3.4
    not-an-ip
    5.6.7.8
  BODY

  SPAMHAUS_BODY = <<~BODY
    ; Spamhaus DROP List
    ; https://www.spamhaus.org/drop/drop.txt
    1.10.16.0/20 ; SBL256894
    1.19.0.0/16 ; SBL434604
    garbage-line-without-cidr ; SBL1
  BODY

  IPSUM_BODY = <<~BODY
    # IPsum Threat Intelligence Feed
    # IP	number of (black)lists
    8.8.8.8\t7
    1.2.3.4\t2
  BODY

  def test_feodo_parses_only_ipv4
    entries = Spectre::Sources::Registry.build("feodo").parse(FEODO_BODY)
    assert_equal %w[1.2.3.4 5.6.7.8], entries.map(&:value)
    assert_nil entries.first.score
    assert_equal "feodo c2", entries.first.note
  end

  def test_spamhaus_parses_cidr_with_reference
    entries = Spectre::Sources::Registry.build("spamhaus_drop").parse(SPAMHAUS_BODY)
    assert_equal %w[1.10.16.0/20 1.19.0.0/16], entries.map(&:value)
    assert_equal "SBL256894", entries.first.note
  end

  def test_ipsum_keeps_blacklist_count_as_score
    entries = Spectre::Sources::Registry.build("ipsum").parse("8.8.8.8\t7\n1.2.3.4\t2\n")
    assert_equal [7, 2], entries.map(&:score)
  end

  def test_tor_and_et_reject_non_ip_lines
    body = "# comment\n8.8.8.8\n\n# another\n1.2.3.4\n"
    %w[tor_exit et_compromised cins blocklist_de].each do |key|
      values = Spectre::Sources::Registry.build(key).parse(body).map(&:value)
      assert_equal %w[8.8.8.8 1.2.3.4], values, "#{key} parsed wrong"
    end
  end

  def test_firehol_accepts_mixed_ip_and_cidr
    body = "# comment\n1.2.3.4\n10.0.0.0/8\nbogus\n"
    values = Spectre::Sources::Registry.build("firehol_level1").parse(body).map(&:value)
    assert_equal %w[1.2.3.4 10.0.0.0/8], values
  end

  def test_registry_knows_every_source
    keys = Spectre::Sources::Registry.keys
    assert_includes keys, "feodo"
    assert_includes keys, "mitre_attack"
    assert_equal keys.uniq, keys
    assert_raises(Spectre::Sources::Registry::UnknownSource) do
      Spectre::Sources::Registry.find("does-not-exist")
    end
  end

  def test_indicator_sources_exclude_knowledge_bases
    assert_empty Spectre::Sources::Registry.indicators.map(&:key) & %w[mitre_attack]
    assert_equal %w[mitre_attack], Spectre::Sources::Registry.knowledge_bases.map(&:key)
  end

  def test_mitre_attack_parses_stix_bundle
    bundle = {
      "type" => "bundle",
      "objects" => [
        {
          "type" => "attack-pattern",
          "id" => "attack-pattern--1",
          "name" => "Phishing",
          "description" => "desc",
          "kill_chain_phases" => [{ "phase_name" => "initial-access" }],
          "x_mitre_platforms" => %w[Windows],
          "external_references" => [
            { "source_name" => "mitre-attack", "external_id" => "T1566",
              "url" => "https://attack.mitre.org/techniques/T1566" },
            { "source_name" => "cve", "external_id" => "CVE-2020-0001", "url" => "http://x" }
          ]
        },
        {
          "type" => "intrusion-set",
          "id" => "intrusion-set--1",
          "name" => "APT-X",
          "aliases" => %w[BadGuy],
          "external_references" => [
            { "source_name" => "mitre-attack", "external_id" => "G0001",
              "url" => "https://attack.mitre.org/groups/G0001" }
          ]
        },
        {
          "type" => "relationship",
          "relationship_type" => "uses",
          "source_ref" => "intrusion-set--1",
          "target_ref" => "attack-pattern--1"
        },
        { "type" => "malware", "id" => "malware--1", "name" => "ignored" }
      ]
    }.to_json

    parsed = Spectre::Sources::Registry.build("mitre_attack").parse(bundle)
    assert_equal 1, parsed[:techniques].size
    assert_equal "Phishing", parsed[:techniques].first[:name]
    assert_equal "initial-access", parsed[:techniques].first[:tactic]
    assert_equal 1, parsed[:groups].size
    assert_equal 1, parsed[:links].size
    assert(parsed[:refs].any? { |r| r[:external_id] == "T1566" })
  end

  def test_tweetfeed_parses_multi_type_csv
    sha256 = "a" * 64
    md5    = "b" * 32
    body = <<~CSV
      2026-12-08 00:00:47,PhishStats,domain,haritrade.rs,#phishing,https://x.com/PhishStats/status/1
      2026-12-08 00:00:47,PhishStats,url,https://haritrade.rs/login,#phishing,https://x.com/PhishStats/status/1
      2026-12-08 00:06:19,skocherhan,ip,159.194.196.38,#C2,https://x.com/skocherhan/status/2
      2026-12-08 00:07:00,analyst,sha256,#{sha256},#malware,https://x.com/analyst/status/3
      2026-12-08 00:07:01,analyst,md5,#{md5},#malware,https://x.com/analyst/status/4
      2026-12-08 00:07:02,analyst,ip,not-an-ip,#bad,https://x.com/analyst/status/5
    CSV

    %w[tweetfeed_24h tweetfeed_7d tweetfeed_30d].each do |key|
      entries = Spectre::Sources::Registry.build(key).parse(body)
      assert_equal 5, entries.size, "#{key} count"
      assert_equal %i[domain url ip sha256 md5], entries.map(&:type)
      assert_equal "159.194.196.38", entries[2].value
      assert_includes entries[2].note, "#C2"
    end
  end

  def test_abuse_ch_feeds_parse_hashes_ips_and_ja3
    sha256 = "0123456789abcdef" * 4
    mb_body = "# MalwareBazaar\n#{sha256}\nnot-a-hash\n"
    mb_entries = Spectre::Sources::Registry.build("malwarebazaar_recent").parse(mb_body)
    assert_equal [sha256], mb_entries.map(&:value)
    assert_equal [:sha256], mb_entries.map(&:type)

    tf_body = <<~CSV
      # ThreatFox CSV
      "2026-12-08 00:00:00","123"," #{sha256}","sha256_hash","payload_delivery","win.cobalt_strike","CS","Cobalt Strike","","90","","c2","0","reporter"
    CSV
    tf_entries = Spectre::Sources::Registry.build("threatfox_recent").parse(tf_body)
    assert_equal [sha256], tf_entries.map(&:value)
    assert_equal [:sha256], tf_entries.map(&:type)
    assert_equal [90], tf_entries.map(&:score)
    assert_includes tf_entries.first.note, "Cobalt Strike"

    sslbl_ip_body = "# Firstseen,DstIP,DstPort\n2025-01-03 11:00:00,203.0.113.5,443\n2025-01-03 11:00:00,bad-ip,443\n"
    sslbl_ip_entries = Spectre::Sources::Registry.build("sslbl_ip").parse(sslbl_ip_body)
    assert_equal ["203.0.113.5"], sslbl_ip_entries.map(&:value)
    assert_equal [:ip], sslbl_ip_entries.map(&:type)
    assert_includes sslbl_ip_entries.first.note, "443"

    ja3 = "b386946a5a44d1ddcc843bc75336dfce"
    sslbl_ja3_body = "# ja3_md5,Firstseen,Lastseen,Listingreason\n#{ja3},2021-01-01,2021-08-03,Dridex\nshort,2021-01-01,2021-08-03,Bad\n"
    sslbl_ja3_entries = Spectre::Sources::Registry.build("sslbl_ja3").parse(sslbl_ja3_body)
    assert_equal [ja3], sslbl_ja3_entries.map(&:value)
    assert_equal [:ja3], sslbl_ja3_entries.map(&:type)
    assert_equal "Dridex", sslbl_ja3_entries.first.note
  end

  def test_threatcluster_feeds_parse_combined_and_typed_lists
    sha256 = "f" * 64
    md5    = "e" * 32
    combined_body = <<~CSV
      type,value
      domain,file-installer.cc
      ipv4,103.168.66.36
      ipv6,2001:db8::1
      hash,#{sha256}
      md5,#{md5}
    CSV
    combined = Spectre::Sources::Registry.build("threatcluster_combined").parse(combined_body)
    assert_equal 5, combined.size
    assert_equal %i[domain ip ip sha256 md5], combined.map(&:type)

    doms = Spectre::Sources::Registry.build("threatcluster_domains").parse("# hdr\nEvil.Example.COM\nnotadomain\n")
    assert_equal ["evil.example.com"], doms.map(&:value)
    assert_equal [:domain], doms.map(&:type)

    ips = Spectre::Sources::Registry.build("threatcluster_ips").parse("# hdr\n103.168.66.36\n2001:db8::5\nbogus\n")
    assert_equal %w[103.168.66.36 2001:db8::5], ips.map(&:value)

    hashes = Spectre::Sources::Registry.build("threatcluster_hashes").parse("# hdr\n#{sha256}\n#{md5}\nshort\n")
    assert_equal [sha256, md5], hashes.map(&:value)
    assert_equal %i[sha256 md5], hashes.map(&:type)
  end

  def test_threatclaw_misp_parses_events_json
    sha256 = "1" * 64
    body = [
      {
        "Event" => {
          "info" => "APT-Test Campaign",
          "Attribute" => [
            { "type" => "ip-dst", "value" => "198.51.100.10" },
            { "type" => "ip-src|port", "value" => "198.51.100.11|443" },
            { "type" => "domain", "value" => "c2.evil.test" },
            { "type" => "domain|ip", "value" => "dual.evil.test|198.51.100.12" },
            { "type" => "url", "value" => "https://c2.evil.test/drop" },
            { "type" => "sha256", "value" => sha256 }
          ]
        }
      }
    ].to_json

    entries = Spectre::Sources::Registry.build("threatclaw_misp").parse(body)
    assert_equal 7, entries.size
    assert_equal %i[ip ip domain domain ip url sha256], entries.map(&:type)
    assert_equal "APT-Test Campaign", entries.first.note
  end

  def test_c2_feeds_parse_c2intel_and_threatview
    c2_dom_body = "#domain,ioc\napi.imageprovidjs.shop,Possible Cobalt Strike C2 Fronted Domain\n"
    c2_dom = Spectre::Sources::Registry.build("c2intel_domains").parse(c2_dom_body)
    assert_equal ["api.imageprovidjs.shop"], c2_dom.map(&:value)
    assert_equal [:domain], c2_dom.map(&:type)

    c2_30d_body = "#domain,ioc,uri_path,ip\na.async.6g.in,Possible Cobalt Strike C2 Domain,/g.pixel,1.69.201.35\n"
    c2_30d = Spectre::Sources::Registry.build("c2intel_30d").parse(c2_30d_body)
    assert_equal %i[domain url ip], c2_30d.map(&:type)
    assert_equal "a.async.6g.in", c2_30d[0].value
    assert_equal "https://a.async.6g.in/g.pixel", c2_30d[1].value
    assert_equal "1.69.201.35", c2_30d[2].value

    cs = Spectre::Sources::Registry.build("threatview_cobaltstrike").parse("# cs\n203.0.113.50\nc2.cobalt.test\n")
    assert_equal %i[ip domain], cs.map(&:type)
    assert_equal %w[203.0.113.50 c2.cobalt.test], cs.map(&:value)

    tv_ip = Spectre::Sources::Registry.build("threatview_ips").parse("100.1.157.102\nbad\n")
    assert_equal ["100.1.157.102"], tv_ip.map(&:value)

    tv_dom = Spectre::Sources::Registry.build("threatview_domains").parse("000009594.xyz\nnotvalid\n")
    assert_equal ["000009594.xyz"], tv_dom.map(&:value)
  end

  def test_phishing_and_malicious_url_feeds
    txt = "# header\nhttps://evil.example/phish\nnot-a-url\nhttp://drop.example/bin\n"
    %w[openphish urlabuse_malware urlabuse_phishing].each do |key|
      entries = Spectre::Sources::Registry.build(key).parse(txt)
      assert_equal ["https://evil.example/phish", "http://drop.example/bin"], entries.map(&:value)
      assert_equal %i[url url], entries.map(&:type)
    end

    json_body = [
      { "url" => "https://swisspass.charm.lk/login", "rtype" => "phishing", "target" => "SwissPass" },
      { "url" => "http://203.0.113.88/drop.exe", "rtype" => "malware", "target" => "" }
    ].to_json
    full = Spectre::Sources::Registry.build("urlabuse_full").parse(json_body)
    assert_equal %i[url domain url ip], full.map(&:type)
    assert_equal "swisspass.charm.lk", full[1].value
    assert_equal "phishing (SwissPass)", full[0].note
    assert_equal "203.0.113.88", full[3].value
  end

  def test_scanner_edge_and_master_feed_directories
    c_ips = Spectre::Sources::Registry.build("carpathian_ips").parse("# Carpathian\n195.178.110.199\n")
    assert_equal ["195.178.110.199"], c_ips.map(&:value)

    paths_json = {
      "entries" => [
        { "path" => "/.git/config", "category" => "git", "event_count" => 1194, "unique_ips" => 847 }
      ]
    }.to_json
    c_paths = Spectre::Sources::Registry.build("carpathian_paths").parse(paths_json)
    assert_equal ["/.git/config"], c_paths.map(&:value)
    assert_equal [:uri_path], c_paths.map(&:type)
    assert_equal [1194], c_paths.map(&:score)

    kev_json = {
      "vulnerabilities" => [
        {
          "cveID" => "CVE-2026-145693",
          "vendorProject" => "Microsoft",
          "product" => "Exchange Server",
          "vulnerabilityName" => "XSS Vulnerability",
          "knownRansomwareCampaignUse" => "Known"
        }
      ]
    }.to_json
    kev = Spectre::Sources::Registry.build("cisa_kev").parse(kev_json)
    assert_equal ["CVE-2026-145693"], kev.map(&:value)
    assert_equal [:cve], kev.map(&:type)
    assert_includes kev.first.note, "[ransomware]"

    catalog_csv = <<~CSV
      Vendor;Description;Category;Url;FeedStatus
      Abuse.ch;Botnet C2 IP Blacklist;IP;https://sslbl.abuse.ch/blacklist/sslipblacklist.csv;Active
    CSV
    %w[bertjanp_feeds kraloveckey_feeds].each do |key|
      cat = Spectre::Sources::Registry.build(key).parse(catalog_csv)
      assert_equal ["https://sslbl.abuse.ch/blacklist/sslipblacklist.csv"], cat.map(&:value)
      assert_equal [:feed_catalog], cat.map(&:type)
      assert_includes cat.first.note, "Abuse.ch [IP/Active]"
    end
  end

  def test_all_requested_feed_urls_are_registered
    expected_urls = [
      "https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/today.csv",
      "https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/week.csv",
      "https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/month.csv",
      "https://bazaar.abuse.ch/export/txt/sha256/recent/",
      "https://threatfox.abuse.ch/export/csv/sha256/recent/",
      "https://sslbl.abuse.ch/blacklist/sslipblacklist.csv",
      "https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv",
      "https://threatcluster.io/api/iocs/public/feed.csv",
      "https://threatcluster.io/api/iocs/public/domains.txt",
      "https://threatcluster.io/api/iocs/public/ips.txt",
      "https://threatcluster.io/api/iocs/public/hashes.txt",
      "https://get.threatclaw.io/api/misp-feed",
      "https://raw.githubusercontent.com/drb-ra/C2IntelFeeds/master/feeds/domainC2s.csv",
      "https://raw.githubusercontent.com/drb-ra/C2IntelFeeds/master/feeds/domainC2swithURLwithIP-30day-filter-abused.csv",
      "https://threatview.io/Downloads/High-Confidence-CobaltStrike-C2%20-Feeds.txt",
      "https://threatview.io/Downloads/IP-High-Confidence-Feed.txt",
      "https://threatview.io/Downloads/DOMAIN-High-Confidence-Feed.txt",
      "https://openphish.com/feed.txt",
      "https://urlabuse.com/public/data/malware_url.txt",
      "https://urlabuse.com/public/data/phishing_url.txt",
      "https://urlabuse.com/public/data/data.json",
      "https://api.carpathian.ai/public/threat-intel/blocklist.txt",
      "https://api.carpathian.ai/public/threat-intel/paths.json",
      "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
      "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
      "https://raw.githubusercontent.com/Bert-JanP/Open-Source-Threat-Intel-Feeds/main/ThreatIntelFeeds.csv",
      "https://raw.githubusercontent.com/kraloveckey/threat-intelligence-feeds/main/threat-intelligence-feeds.csv"
    ]

    registered_urls = Spectre::Sources::Registry.all.map(&:url)
    expected_urls.each do |u|
      assert_includes registered_urls, u, "missing feed URL: #{u}"
    end
  end
end
