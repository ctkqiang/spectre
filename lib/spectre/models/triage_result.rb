# frozen_string_literal: true

module Spectre
  module Models
    # Everything one triage produced, ready to be rendered by a reporter.
    # Supports both IP targets (classic Indicator) and non-IP IOCs (domain,
    # url, sha256, sha1, md5, ja3, cve, uri_path).
    class TriageResult
      attr_reader :indicator, :ioc_type, :findings, :geo, :warnings, :mode,
                  :source_url, :resolved_ips
      attr_accessor :score, :verdict, :reasons, :enriched_at, :elapsed_ms,
                    :benign_context, :allowlisted, :attack_techniques,
                    :live_extras

      def initialize(indicator:, ioc_type: :ip, findings: [], geo: nil, mode: :offline,
                     warnings: [], source_url: nil, resolved_ips: nil)
        @indicator         = indicator
        @ioc_type          = ioc_type.to_sym
        @findings          = findings
        @geo               = geo
        @mode              = mode
        @warnings          = warnings
        @source_url        = source_url
        @resolved_ips      = resolved_ips ? Array(resolved_ips) : []
        @score             = 0
        @verdict           = Verdict.unknown
        @reasons           = []
        @elapsed_ms        = 0.0
        @enriched_at       = nil
        @benign_context    = nil
        @allowlisted       = nil
        @attack_techniques = []
        @live_extras       = {}
      end

      def target   = indicator.to_s
      def ip       = indicator.to_s
      def ip?      = ioc_type == :ip
      def private? = indicator.respond_to?(:private?) ? indicator.private? : false
      def malicious? = verdict == Verdict.malicious
      def live?    = mode == :live
      def allowlisted? = !allowlisted.nil?

      def feeds
        findings.map(&:feed_key).uniq
      end

      def add_warning(message)
        @warnings << message
        self
      end

      def to_h
        base = {
          ip: ip,
          target: target,
          ioc_type: ioc_type.to_s,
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
        base[:benign_context]    = benign_context if benign_context
        base[:allowlisted]       = allowlisted if allowlisted
        base[:attack_techniques] = attack_techniques unless attack_techniques.empty?
        base[:live_extras]       = live_extras unless live_extras.empty?

        return base unless source_url

        {
          ip: ip,
          source_url: source_url,
          resolved_ips: resolved_ips
        }.merge(base)
      end
    end
  end
end
