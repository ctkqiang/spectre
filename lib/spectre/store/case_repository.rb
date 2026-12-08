# frozen_string_literal: true

require "json"

module Spectre
  module Store
    # Incident case workspaces: group triaged indicators, notes, tags, and
    # severity under an incident ID (e.g. INC-2026-042).
    class CaseRepository
      VALID_STATUSES = %w[open investigating contained closed].freeze
      VALID_SEVERITIES = %w[low medium high critical].freeze

      def initialize(db)
        @db = db
      end

      def create(case_key:, title:, severity: "medium", description: nil, tags: [])
        key = case_key.to_s.strip
        raise UsageError, "case key cannot be empty" if key.empty?
        raise UsageError, "case title cannot be empty" if title.to_s.strip.empty?

        sev = severity.to_s.downcase
        raise UsageError, "invalid severity #{sev.inspect} (#{VALID_SEVERITIES.join('|')})" unless VALID_SEVERITIES.include?(sev)

        tag_str = Array(tags).map { |t| t.to_s.strip }.reject(&:empty?).uniq.join(",")
        @db.run(<<~SQL, [key, title.to_s.strip, "open", sev, description, tag_str])
          INSERT INTO cases (case_key, title, status, severity, description, tags)
          VALUES (?, ?, ?, ?, ?, ?)
        SQL
        find(key)
      rescue SQLite3::ConstraintException
        raise UsageError, "case #{key.inspect} already exists"
      end

      def find(case_key)
        return nil unless @db.table_exists?("cases")

        row = @db.first_row("SELECT * FROM cases WHERE case_key = ?", [case_key.to_s.strip])
        return nil unless row

        hydrate(row.to_h)
      end

      def all(status: nil)
        return [] unless @db.table_exists?("cases")

        rows = if status
                 @db.select_hashes("SELECT * FROM cases WHERE status = ? ORDER BY updated_at DESC, id DESC", [status.to_s])
               else
                 @db.select_hashes("SELECT * FROM cases ORDER BY updated_at DESC, id DESC")
               end
        rows.map { |r| hydrate(r, include_details: false) }
      end

      def update_status(case_key, status)
        st = status.to_s.downcase
        raise UsageError, "invalid status #{st.inspect} (#{VALID_STATUSES.join('|')})" unless VALID_STATUSES.include?(st)

        record = require_case(case_key)
        @db.run("UPDATE cases SET status = ?, updated_at = datetime('now') WHERE id = ?", [st, record["id"]])
        find(case_key)
      end

      def add_tags(case_key, new_tags)
        record = require_case(case_key)
        existing = record["tags_list"]
        merged = (existing + Array(new_tags).map { |t| t.to_s.strip }.reject(&:empty?)).uniq
        @db.run("UPDATE cases SET tags = ?, updated_at = datetime('now') WHERE id = ?", [merged.join(","), record["id"]])
        find(case_key)
      end

      def add_item(case_key, ioc_type:, value:, verdict: nil, score: 0, result_hash: nil, note: nil)
        record = require_case(case_key)
        json = result_hash ? result_hash.to_json : nil
        @db.run(<<~SQL, [record["id"], ioc_type.to_s, value.to_s.strip, verdict&.to_s, score.to_i, json, note])
          INSERT INTO case_items (case_id, ioc_type, value, verdict, score, result_json, note)
          VALUES (?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(case_id, ioc_type, value) DO UPDATE SET
            verdict     = excluded.verdict,
            score       = excluded.score,
            result_json = COALESCE(excluded.result_json, case_items.result_json),
            note        = COALESCE(excluded.note, case_items.note),
            added_at    = datetime('now')
        SQL
        @db.run("UPDATE cases SET updated_at = datetime('now') WHERE id = ?", [record["id"]])
        find(case_key)
      end

      def add_note(case_key, body:, author: nil)
        raise UsageError, "note body cannot be empty" if body.to_s.strip.empty?

        record = require_case(case_key)
        @db.run("INSERT INTO case_notes (case_id, body, author) VALUES (?, ?, ?)",
                [record["id"], body.to_s.strip, author])
        @db.run("UPDATE cases SET updated_at = datetime('now') WHERE id = ?", [record["id"]])
        find(case_key)
      end

      def delete(case_key)
        @db.run("DELETE FROM cases WHERE case_key = ?", [case_key.to_s.strip])
      end

      def count
        return 0 unless @db.table_exists?("cases")

        @db.count("cases")
      end

      private

      def require_case(case_key)
        find(case_key) || raise(UsageError, "unknown case #{case_key.inspect}")
      end

      def hydrate(row, include_details: true)
        row["tags_list"] = row["tags"].to_s.split(",").map(&:strip).reject(&:empty?)
        row["item_count"] = @db.scalar("SELECT COUNT(*) FROM case_items WHERE case_id = ?", [row["id"]]).to_i
        row["note_count"] = @db.scalar("SELECT COUNT(*) FROM case_notes WHERE case_id = ?", [row["id"]]).to_i
        if include_details
          row["items"] = @db.select_hashes(
            "SELECT * FROM case_items WHERE case_id = ? ORDER BY score DESC, added_at DESC", [row["id"]]
          ).map do |item|
            item["result"] = item["result_json"] ? JSON.parse(item["result_json"]) : nil
            item
          rescue JSON::ParserError
            item["result"] = nil
            item
          end
          row["notes"] = @db.select_hashes(
            "SELECT * FROM case_notes WHERE case_id = ? ORDER BY created_at ASC, id ASC", [row["id"]]
          )
        end
        row
      end
    end
  end
end
