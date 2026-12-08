# frozen_string_literal: true

module Spectre
  module Triage
    # Automatically maps correlated feed hits & categories to relevant MITRE ATT&CK
    # techniques (enriched from the local ATT&CK SQLite KB when synced, with
    # curated built-in fallback names/tactics so it always works offline).
    class AttackMapper
      FALLBACK_TECHNIQUES = {
        "T1071"     => { name: "Application Layer Protocol", tactic: "command-and-control" },
        "T1095"     => { name: "Non-Application Layer Protocol", tactic: "command-and-control" },
        "T1573"     => { name: "Encrypted Channel", tactic: "command-and-control" },
        "T1573.002" => { name: "Asymmetric Cryptography", tactic: "command-and-control" },
        "T1090.003" => { name: "Multi-hop Proxy", tactic: "command-and-control" },
        "T1566"     => { name: "Phishing", tactic: "initial-access" },
        "T1566.002" => { name: "Spearphishing Link", tactic: "initial-access" },
        "T1190"     => { name: "Exploit Public-Facing Application", tactic: "initial-access" },
        "T1595"     => { name: "Active Scanning", tactic: "reconnaissance" },
        "T1110"     => { name: "Brute Force", tactic: "credential-access" },
        "T1105"     => { name: "Ingress Tool Transfer", tactic: "command-and-control" },
        "T1204.002" => { name: "Malicious File", tactic: "execution" },
        "T1583.003" => { name: "Virtual Private Server", tactic: "resource-development" },
        "T1584.005" => { name: "Botnet", tactic: "resource-development" }
      }.freeze

      CATEGORY_MAP = {
        "c2"         => %w[T1071 T1573 T1105],
        "botnet_c2"  => %w[T1071 T1584.005 T1105],
        "phishing"   => %w[T1566 T1566.002],
        "malware"    => %w[T1105 T1204.002],
        "scanner"    => %w[T1595 T1110],
        "anonymizer" => %w[T1090.003],
        "hijack"     => %w[T1583.003 T1071],
        "hijacked"   => %w[T1583.003 T1071],
        "hostile"    => %w[T1071 T1595],
        "vuln"       => %w[T1190]
      }.freeze

      FEED_MAP = {
        "feodo"                   => %w[T1071 T1584.005],
        "threatview_cobaltstrike" => %w[T1071 T1573 T1105],
        "sslbl_ja3"               => %w[T1573.002 T1071],
        "sslbl_ip"                => %w[T1573.002 T1071],
        "carpathian_paths"        => %w[T1190 T1595],
        "cisa_kev"                => %w[T1190],
        "tor_exit"                => %w[T1090.003],
        "blocklist_de"            => %w[T1110 T1595],
        "openphish"               => %w[T1566.002],
        "urlabuse_phishing"       => %w[T1566.002],
        "malwarebazaar_recent"    => %w[T1204.002 T1105]
      }.freeze

      def initialize(attack_repo: nil)
        @attack_repo = attack_repo
      end

      # @param findings [Array<Spectre::Models::Finding>]
      # @return [Array<Hash>] deduplicated mapped ATT&CK techniques
      def map(findings)
        return [] if findings.nil? || findings.empty?

        ids = []
        findings.each do |f|
          ids.concat(FEED_MAP.fetch(f.feed_key.to_s, []))
          ids.concat(CATEGORY_MAP.fetch(f.category.to_s, []))
          note = f.note.to_s.downcase
          ids << "T1071" if note.include?("cobalt") || note.include?("beacon") || note.include?("c2")
          ids << "T1566.002" if note.include?("phish")
          ids << "T1190" if note.include?("exploit") || note.include?("cve-") || note.include?("ransomware")
        end

        ids.uniq.map { |tid| resolve_technique(tid) }
      end

      private

      def resolve_technique(tid)
        if @attack_repo
          row = @attack_repo.technique(tid)
          if row
            groups = @attack_repo.groups_for_technique(tid).first(5).map { |g| g["name"] }
            return {
              id: row["id"],
              name: row["name"],
              tactic: row["tactic"],
              url: row["url"],
              groups: groups
            }.compact
          end
        end

        fb = FALLBACK_TECHNIQUES[tid] || { name: tid, tactic: "unknown" }
        {
          id: tid,
          name: fb[:name],
          tactic: fb[:tactic],
          url: "https://attack.mitre.org/techniques/#{tid.tr('.', '/')}/"
        }
      end
    end
  end
end
