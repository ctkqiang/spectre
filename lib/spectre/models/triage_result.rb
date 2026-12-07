# frozen_string_literal: true

module Spectre
  module Models
    # Everything one triage produced, ready to be rendered by a reporter.
    class TriageResult
      attr_reader :indicator, :findings, :geo, :warnings, :mode, :elapsed_ms
      attr_accessor :score, :verdict, :reasons, :enriched_at, :elapsed_ms

      def initialize(indicator:, findings: [], geo: nil, mode: :offline, warnings: [])
        @indicator  = indicator
        @findings   = findings
        @geo        = geo
        @mode       = mode
        @warnings   = warnings
        @score      = 0
        @verdict    = Verdict.unknown
        @reasons    = []
        @elapsed_ms = 0.0
        @enriched_at = nil
      end

      def ip = indicator.to_s
      def private? = indicator.private?
      def malicious? = verdict == Verdict.malicious
      def live? = mode == :live

      def feeds
        findings.map(&:feed_key).uniq
      end

      def add_warning(message)
        @warnings << message
        self
      end

      def to_h
        {
          ip: ip,
          mode: mode.to_s,
          verdict: verdict.to_s,
          score: score,
          reasons: reasons,
          private: private?,
          feeds: feeds,
          findings: findings.map(&:to_h),
          geo: geo&.to_h,
          warnings: warnings,
          enriched_at: enriched_at,
          elapsed_ms: elapsed_ms.round(2)
        }
      end
    end
  end
end
