# frozen_string_literal: true

require "json"

module Spectre
  module Report
    # Machine readable output: `spectre triage <ip> --format json`.
    class JsonReport
      SCHEMA = "spectre.triage.v1".freeze

      def render(result)
        JSON.pretty_generate(
          schema: SCHEMA,
          generated_at: Time.now.utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
          **result.to_h
        ) + "\n"
      end

      # Multi-target output stays valid JSON: one array of triage documents.
      def render_many(results)
        JSON.pretty_generate(
          schema: SCHEMA,
          generated_at: Time.now.utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
          results: results.map(&:to_h)
        ) + "\n"
      end
    end
  end
end
