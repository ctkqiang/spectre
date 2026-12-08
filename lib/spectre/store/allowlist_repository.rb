# frozen_string_literal: true

require "ipaddr"

module Spectre
  module Store
    # Manages user-defined allowlist entries (IPs, CIDRs, domains, hashes, URLs)
    # so analysts can suppress known-good corporate assets and reduce noise.
    class AllowlistRepository
      def initialize(db)
        @db = db
      end

      def add(value, type: nil, reason: nil, added_by: nil)
        norm_type, norm_val = normalize(value, type)
        @db.run(<<~SQL, [norm_type, norm_val, reason, added_by])
          INSERT INTO allowlist (ioc_type, value, reason, added_by)
          VALUES (?, ?, ?, ?)
          ON CONFLICT(ioc_type, value) DO UPDATE SET
            reason   = COALESCE(excluded.reason, allowlist.reason),
            added_by = COALESCE(excluded.added_by, allowlist.added_by)
        SQL
        find_exact(norm_val, type: norm_type)
      end

      def remove(value, type: nil)
        if type
          norm_type, norm_val = normalize(value, type)
          @db.run("DELETE FROM allowlist WHERE ioc_type = ? AND value = ?", [norm_type, norm_val])
        else
          trimmed = value.to_s.strip
          @db.run("DELETE FROM allowlist WHERE value IN (?, ?, ?)", [trimmed, trimmed.downcase, trimmed.upcase])
        end
      end

      def all
        return [] unless @db.table_exists?("allowlist")

        @db.select_hashes("SELECT * FROM allowlist ORDER BY ioc_type, value")
      end

      def count
        return 0 unless @db.table_exists?("allowlist")

        @db.count("allowlist")
      end

      # Returns the matching allowlist row (Hash) or nil.
      # Supports exact match, CIDR containment for IPs, and apex/suffix match for domains.
      def match(value, type: nil)
        return nil unless @db.table_exists?("allowlist")

        str = value.to_s.strip
        return nil if str.empty?

        exact = find_exact(str, type: type)
        return exact if exact

        if ip_string?(str)
          target_ip = IPAddr.new(str)
          @db.select_hashes("SELECT * FROM allowlist WHERE ioc_type = 'cidr'").each do |row|
            net = IPAddr.new(row["value"])
            return row if net.ipv4? == target_ip.ipv4? && net.include?(target_ip)
          rescue IPAddr::InvalidAddressError
            next
          end
        end

        if type.to_s == "domain" || (type.nil? && str.include?(".") && !str.include?("://") && !ip_string?(str))
          host = str.downcase.chomp(".")
          labels = host.split(".")
          if labels.size > 2
            (1..(labels.size - 2)).each do |idx|
              ancestor = labels[idx..].join(".")
              hit = @db.first_row("SELECT * FROM allowlist WHERE ioc_type = 'domain' AND value = ?", [ancestor])
              return hit.to_h if hit
            end
          end
        end

        nil
      end

      private

      def find_exact(value, type: nil)
        if type
          norm_type, norm_val = normalize(value, type)
          row = @db.first_row("SELECT * FROM allowlist WHERE ioc_type = ? AND value = ?", [norm_type, norm_val])
          row&.to_h
        else
          trimmed = value.to_s.strip
          row = @db.first_row("SELECT * FROM allowlist WHERE value IN (?, ?, ?)",
                              [trimmed, trimmed.downcase, trimmed.upcase])
          row&.to_h
        end
      end

      def normalize(value, type)
        str = value.to_s.strip
        inferred = type ? type.to_s.downcase : infer_type(str)
        val = case inferred
              when "ip", "cidr"
                Models::Indicator.parse(str).to_s
              when "domain", "sha256", "sha1", "md5", "ja3"
                str.downcase.chomp(".")
              when "cve"
                str.upcase
              else
                str
              end
        [inferred, val]
      end

      def infer_type(str)
        ind = Models::Indicator.parse(str)
        ind.cidr? ? "cidr" : "ip"
      rescue InvalidIndicator
        return "cve" if str.match?(/\ACVE-\d{4}-\d{4,}\z/i)
        return "sha256" if str.match?(/\A[0-9a-f]{64}\z/i)
        return "sha1" if str.match?(/\A[0-9a-f]{40}\z/i)
        return "md5" if str.match?(/\A[0-9a-f]{32}\z/i)
        return "url" if str.include?("://")

        "domain"
      end

      def ip_string?(str)
        return false if str.include?("/")

        IPAddr.new(str)
        true
      rescue IPAddr::InvalidAddressError, ArgumentError
        false
      end
    end
  end
end
