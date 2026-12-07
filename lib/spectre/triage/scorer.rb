# frozen_string_literal: true

module Spectre
  module Triage
    # Turns correlated feed hits into a numeric score and a verdict.
    #
    # The model is deliberately simple and explainable: every feed carries a
    # fixed weight, IPsum's blacklist count adds a bounded bonus, the total is
    # capped at 100 and mapped onto ordered verdicts.
    class Scorer
      CAP = 100

      THRESHOLDS = {
        malicious: 65,
        suspicious: 35,
        low: 12
      }.freeze

      # @param findings [Array<Spectre::Models::Finding>]
      # @return [Hash] :score, :verdict, :reasons
      def score(findings)
        return { score: 0, verdict: Models::Verdict.unknown, reasons: ["no cached intel for this IP"] } if findings.empty?

        total = findings.sum(&:contribution)
        total = [total, CAP].min

        {
          score: total,
          verdict: verdict_for(total),
          reasons: reasons_for(findings, total)
        }
      end

      def verdict_for(total)
        return Models::Verdict.malicious if total >= THRESHOLDS[:malicious]
        return Models::Verdict.suspicious if total >= THRESHOLDS[:suspicious]
        return Models::Verdict.low if total >= THRESHOLDS[:low]

        Models::Verdict.clean
      end

      private

      def reasons_for(findings, total)
        top = findings.max_by(&:contribution)
        reasons = [
          "#{findings.size} feed hit(s) across #{findings.map(&:feed_key).uniq.size} source(s) -> #{total}/#{CAP}"
        ]
        reasons << "dominant source: #{top.feed_key} (+#{top.contribution})" if top
        categories = findings.map(&:category).uniq
        reasons << "categories: #{categories.join(', ')}"
        reasons
      end
    end
  end
end
