# frozen_string_literal: true

module Spectre
  module Models
    # A verdict is an ordered severity level. Ordering (and therefore scoring
    # thresholds) lives here so every command agrees on what "malicious" means.
    class Verdict
      include Comparable

      LEVELS = {
        clean: 0,
        unknown: 0,
        low: 1,
        suspicious: 2,
        malicious: 3
      }.freeze

      attr_reader :level

      def initialize(level)
        raise ArgumentError, "unknown verdict #{level.inspect}" unless LEVELS.key?(level)

        @level = level
      end

      def self.clean      = new(:clean)
      def self.unknown    = new(:unknown)
      def self.low        = new(:low)
      def self.suspicious = new(:suspicious)
      def self.malicious  = new(:malicious)

      def score = LEVELS.fetch(level)

      def <=>(other)
        score <=> other.score
      end

      def to_s = level.to_s

      def to_sym = level
    end
  end
end
