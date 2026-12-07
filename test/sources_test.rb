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
end
