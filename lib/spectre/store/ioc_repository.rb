# frozen_string_literal: true

require "uri"

module Spectre
  module Store
    # Stores normalized non-IP IOCs (domains, URLs, file hashes, JA3, URI paths,
    # CVEs, feed catalog entries) and answers fast indexed lookups.
    class IocRepository
      LOWERCASE_TYPES = %w[domain sha256 sha1 md5 hash ja3].freeze
      UPPERCASE_TYPES = %w[cve].freeze

      def initialize(db)
        @db = db
      end

      # Replace every non-IP IOC a feed contributed on this sync.
      def replace_for_feed(feed_id, entries)
        inserted = 0
        @db.transaction do
          @db.run("DELETE FROM ioc_hits WHERE feed_id = ?", [feed_id])
          next if entries.empty?

          conn = @db.connection
          upsert_ioc = conn.prepare(<<~SQL)
            INSERT INTO iocs (ioc_type, value)
            VALUES (?, ?)
            ON CONFLICT(ioc_type, value) DO UPDATE SET last_seen = datetime('now')
          SQL
          select_ioc = conn.prepare("SELECT id FROM iocs WHERE ioc_type = ? AND value = ?")
          upsert_hit = conn.prepare(<<~SQL)
            INSERT INTO ioc_hits (ioc_id, feed_id, raw_score, note)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(ioc_id, feed_id) DO UPDATE SET
              raw_score = excluded.raw_score,
              note      = excluded.note,
              last_seen = datetime('now')
          SQL

          begin
            seen = {}
            entries.each do |entry|
              type = (entry.type || :ioc).to_s.downcase
              value = normalize(type, entry.value)
              next if value.empty?

              key = [type, value]
              next if seen[key]

              seen[key] = true
              upsert_ioc.execute(type, value)
              ioc_id = select_ioc.execute(type, value).first["id"]
              upsert_hit.execute(ioc_id, feed_id, entry.score, entry.note)
              inserted += 1
            end
          ensure
            upsert_ioc.close
            select_ioc.close
            upsert_hit.close
          end
        end
        inserted
      end

      # Exact lookup for an IOC value (optionally scoped to a specific type).
      def find(value, type: nil)
        if type
          norm_type = type.to_s.downcase
          norm_val = normalize(norm_type, value)
          @db.select_hashes(<<~SQL, [norm_type, norm_val])
            #{IOC_SELECT}
            WHERE i.ioc_type = ? AND i.value = ?
            ORDER BY f.weight DESC, f.source_key
          SQL
        else
          trimmed = value.to_s.strip
          @db.select_hashes(<<~SQL, [trimmed, trimmed.downcase, trimmed.upcase])
            #{IOC_SELECT}
            WHERE i.value IN (?, ?, ?)
            ORDER BY f.weight DESC, f.source_key
          SQL
        end
      end

      # Correlate a URL or hostname against cached URL, domain, and URI path IOCs.
      def find_for_url(raw_url)
        str = raw_url.to_s.strip
        return [] if str.empty?

        results = []
        seen = {}

        url_candidates = [str]
        url_candidates << str.chomp("/") if str.end_with?("/")
        url_candidates << "#{str}/" unless str.end_with?("/")

        url_candidates.uniq.each do |candidate|
          find(candidate, type: :url).each do |row|
            k = [row["feed_key"], row["ioc_type"], row["indicator"]]
            next if seen[k]

            seen[k] = true
            results << row
          end
        end

        host, path = extract_host_and_path(str)
        if host && !host.empty?
          find_domain(host).each do |row|
            k = [row["feed_key"], row["ioc_type"], row["indicator"]]
            next if seen[k]

            seen[k] = true
            results << row
          end
        end

        if path && !path.empty? && path != "/"
          find(path, type: :uri_path).each do |row|
            k = [row["feed_key"], row["ioc_type"], row["indicator"]]
            next if seen[k]

            seen[k] = true
            results << row
          end
        end

        results.sort_by { |r| [-r["weight"].to_i, r["feed_key"].to_s] }
      end

      # Match exact domain plus parent apex domains (e.g. a.b.evil.com -> b.evil.com, evil.com).
      def find_domain(domain)
        host = normalize("domain", domain)
        return [] if host.empty?

        candidates = domain_ancestors(host)
        placeholders = candidates.map { "?" }.join(", ")
        @db.select_hashes(<<~SQL, candidates)
          #{IOC_SELECT}
          WHERE i.ioc_type = 'domain' AND i.value IN (#{placeholders})
          ORDER BY f.weight DESC, f.source_key
        SQL
      end

      # Search IOCs by substring in value or note, optionally scoped by type or feed.
      def search(query, type: nil, feed_key: nil, limit: 50)
        return [] unless @db.table_exists?("iocs")

        clauses = []
        binds = []
        unless query.to_s.strip.empty?
          like = "%#{query.to_s.strip}%"
          clauses << "(i.value LIKE ? OR COALESCE(h.note, '') LIKE ?)"
          binds.push(like, like)
        end
        if type
          clauses << "i.ioc_type = ?"
          binds << type.to_s.downcase
        end
        if feed_key
          clauses << "f.source_key = ?"
          binds << feed_key.to_s
        end

        where = clauses.empty? ? "" : "WHERE #{clauses.join(' AND ')}"
        binds << limit.to_i

        @db.select_hashes(<<~SQL, binds)
          #{IOC_SELECT}
          #{where}
          ORDER BY f.weight DESC, i.last_seen DESC, i.value
          LIMIT ?
        SQL
      end

      # List IOCs of a specific type (useful for CISA KEV, feed catalogs, etc.).
      def list_by_type(type, feed_key: nil, note_contains: nil, limit: 100)
        return [] unless @db.table_exists?("iocs")

        clauses = ["i.ioc_type = ?"]
        binds = [type.to_s.downcase]
        if feed_key
          clauses << "f.source_key = ?"
          binds << feed_key.to_s
        end
        if note_contains && !note_contains.to_s.strip.empty?
          clauses << "COALESCE(h.note, '') LIKE ?"
          binds << "%#{note_contains.to_s.strip}%"
        end
        binds << limit.to_i

        @db.select_hashes(<<~SQL, binds)
          #{IOC_SELECT}
          WHERE #{clauses.join(' AND ')}
          ORDER BY i.value DESC
          LIMIT ?
        SQL
      end

      def count
        return 0 unless @db.table_exists?("iocs")

        @db.count("iocs")
      end

      def hits_count
        return 0 unless @db.table_exists?("ioc_hits")

        @db.count("ioc_hits")
      end

      def counts_by_type
        return {} unless @db.table_exists?("iocs")

        @db.select_hashes("SELECT ioc_type, COUNT(*) AS cnt FROM iocs GROUP BY ioc_type ORDER BY cnt DESC")
           .each_with_object({}) { |r, out| out[r["ioc_type"]] = r["cnt"].to_i }
      end

      private

      IOC_SELECT = <<~SQL
        SELECT i.value        AS indicator,
               i.ioc_type     AS ioc_type,
               i.first_seen   AS indicator_first_seen,
               f.source_key   AS feed_key,
               f.name         AS feed_name,
               f.url          AS feed_url,
               f.category     AS category,
               f.weight       AS weight,
               f.last_sync_at AS feed_synced_at,
               h.raw_score    AS raw_score,
               h.note         AS note,
               h.first_seen   AS first_seen,
               h.last_seen    AS last_seen
        FROM iocs i
        JOIN ioc_hits h ON h.ioc_id = i.id
        JOIN feeds f    ON f.id = h.feed_id
      SQL

      def normalize(type, raw)
        val = raw.to_s.strip
        return "" if val.empty?

        if LOWERCASE_TYPES.include?(type)
          val = val.downcase
          val = val.chomp(".") if type == "domain"
          val
        elsif UPPERCASE_TYPES.include?(type)
          val.upcase
        else
          val
        end
      end

      def domain_ancestors(host)
        labels = host.split(".")
        return [host] if labels.size <= 2

        (0..(labels.size - 2)).map { |i| labels[i..].join(".") }.uniq
      end

      def extract_host_and_path(raw)
        refanged = raw.gsub(/\Ahxxp(s?):/i, 'http\1:')
                      .gsub("[.]", ".")
                      .gsub("(.)", ".")
        with_scheme = refanged.include?("://") ? refanged : "http://#{refanged}"
        uri = URI.parse(with_scheme)
        host = uri.host&.downcase&.chomp(".")
        path = uri.path.to_s
        [host, path]
      rescue URI::InvalidURIError
        [nil, nil]
      end
    end
  end
end
