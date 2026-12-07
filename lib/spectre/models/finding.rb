# frozen_string_literal: true

module Spectre
  module Models
    # One (indicator, feed) correlation produced by a triage.
    class Finding
      attr_reader :indicator, :feed_key, :feed_name, :feed_url, :category,
                  :weight, :raw_score, :note, :first_seen, :last_seen

      def initialize(indicator:, feed_key:, feed_name:, feed_url:, category:,
                     weight:, raw_score: nil, note: nil, first_seen: nil, last_seen: nil)
        @indicator  = indicator
        @feed_key   = feed_key
        @feed_name  = feed_name
        @feed_url   = feed_url
        @category   = category
        @weight     = weight
        @raw_score  = raw_score
        @note       = note
        @first_seen = first_seen
        @last_seen  = last_seen
      end

      def contribution
        return weight if raw_score.nil?

        # Feeds such as IPsum carry their own confidence count; fold it in
        # without letting a single feed dominate the whole score.
        [weight + (raw_score.to_i / 5), 100].min
      end

      def to_h
        {
          indicator: indicator.to_s,
          feed: feed_key,
          feed_name: feed_name,
          category: category,
          weight: weight,
          raw_score: raw_score,
          note: note,
          contribution: contribution,
          first_seen: first_seen,
          last_seen: last_seen,
          url: feed_url
        }
      end
    end
  end
end
