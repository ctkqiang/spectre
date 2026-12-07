# frozen_string_literal: true

require "test_helper"

class ScorerTest < Minitest::Test
  include SpectreTestHelpers

  def finding(weight:, feed: "f", raw_score: nil, category: :hostile)
    Spectre::Models::Finding.new(
      indicator: Spectre::Models::Indicator.parse("1.2.3.4"),
      feed_key: feed, feed_name: feed, feed_url: "https://example.invalid",
      category: category, weight: weight, raw_score: raw_score
    )
  end

  def test_no_findings_means_unknown
    outcome = Spectre::Triage::Scorer.new.score([])
    assert_equal Spectre::Models::Verdict.unknown, outcome[:verdict]
    assert_equal 0, outcome[:score]
  end

  def test_single_low_weight_feed_is_clean_or_low
    scorer = Spectre::Triage::Scorer.new
    assert_equal Spectre::Models::Verdict.clean, scorer.score([finding(weight: 5)])[:verdict]
    assert_equal Spectre::Models::Verdict.low, scorer.score([finding(weight: 20)])[:verdict]
  end

  def test_thresholds
    scorer = Spectre::Triage::Scorer.new
    assert_equal Spectre::Models::Verdict.suspicious, scorer.score([finding(weight: 40)])[:verdict]
    assert_equal Spectre::Models::Verdict.malicious, scorer.score([finding(weight: 80)])[:verdict]
  end

  def test_score_is_capped_at_100
    findings = Array.new(6) { |i| finding(weight: 60, feed: "f#{i}") }
    outcome = Spectre::Triage::Scorer.new.score(findings)
    assert_equal 100, outcome[:score]
    assert_equal Spectre::Models::Verdict.malicious, outcome[:verdict]
  end

  def test_raw_score_bonus_is_bounded
    plain = finding(weight: 20, feed: "a")
    boosted = finding(weight: 20, feed: "a", raw_score: 10_000)
    assert_operator boosted.contribution, :<=, 100
    assert_operator boosted.contribution, :>, plain.contribution
  end

  def test_verdict_ordering
    v = Spectre::Models::Verdict
    assert_operator v.clean, :<, v.low
    assert_operator v.low, :<, v.suspicious
    assert_operator v.suspicious, :<, v.malicious
    assert_equal "malicious", v.malicious.to_s
    assert_raises(ArgumentError) { Spectre::Models::Verdict.new(:bogus) }
  end
end
