# frozen_string_literal: true

require "json"

module Spectre
  module Report
    # Machine readable output: `spectre triage <ip> --format json`.
    class JsonReport
      SCHEMA = "spectre.triage.v1".freeze

      def initialize(defang: false)
        @defang = defang
      end

      def render(result)
        doc = result.to_h
        doc = defang_hash(doc) if @defang
        JSON.pretty_generate(
          schema: SCHEMA,
          generated_at: Time.now.utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
          **doc
        ) + "\n"
      end

      # Multi-target output stays valid JSON: one array of triage documents.
      def render_many(results)
        docs = results.map do |r|
          h = r.to_h
          @defang ? defang_hash(h) : h
        end
        JSON.pretty_generate(
          schema: SCHEMA,
          generated_at: Time.now.utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
          results: docs
        ) + "\n"
      end

      private

      def defang_hash(h)
        copy = h.dup
        %i[ip target source_url].each do |k|
          copy[k] = Services::Defang.defang(copy[k]) if copy[k]
        end
        copy
      end
    end
  end
end
