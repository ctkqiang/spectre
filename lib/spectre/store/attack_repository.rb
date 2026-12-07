# frozen_string_literal: true

module Spectre
  module Store
    # Read/write access to the cached MITRE ATT&CK Enterprise knowledge base.
    class AttackRepository
      def initialize(db)
        @db = db
      end

      def replace_all(techniques:, groups:, links:, refs:)
        @db.transaction do
          @db.run("DELETE FROM attack_technique_groups")
          @db.run("DELETE FROM attack_external_refs")
          @db.run("DELETE FROM attack_techniques")
          @db.run("DELETE FROM attack_groups")

          techniques.each do |t|
            binds = [t[:id], t[:name], t[:tactic], t[:platform],
                     t[:subtechnique] ? 1 : 0, t[:description], t[:url],
                     t[:revoked] ? 1 : 0]
            @db.run(<<~SQL, binds)
              INSERT INTO attack_techniques
                (id, name, tactic, platform, is_subtechnique, description, url, revoked)
              VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            SQL
          end

          groups.each do |g|
            @db.run(<<~SQL, [g[:id], g[:name], g[:aliases], g[:description], g[:url]])
              INSERT INTO attack_groups (id, name, aliases, description, url)
              VALUES (?, ?, ?, ?, ?)
            SQL
          end

          links.each do |l|
            @db.run(
              "INSERT OR IGNORE INTO attack_technique_groups (technique_id, group_id) VALUES (?, ?)",
              [l[:technique_id], l[:group_id]]
            )
          end

          refs.each do |r|
            @db.run(<<~SQL, [r[:object_id], r[:source], r[:external_id].to_s, r[:url]])
              INSERT OR IGNORE INTO attack_external_refs
                (object_id, source, external_id, url)
              VALUES (?, ?, ?, ?)
            SQL
          end
        end
        techniques.size
      end

      # Free-text search across technique/group names, descriptions and CVE ids.
      def search(query, limit: 25)
        like = "%#{query}%"
        cap = Integer(limit) # interpolated: sqlite3 rejects a bound LIMIT here
        techniques = @db.select_hashes(<<~SQL, [like, like, like, like])
          SELECT t.*, GROUP_CONCAT(r.external_id) AS cves
          FROM attack_techniques t
          LEFT JOIN attack_external_refs r
            ON r.object_id = t.id AND r.source = 'cve'
          WHERE t.name LIKE ? OR t.description LIKE ? OR t.tactic LIKE ?
             OR r.external_id LIKE ?
          GROUP BY t.id
          ORDER BY t.is_subtechnique, t.id
          LIMIT #{cap}
        SQL

        groups = @db.select_hashes(<<~SQL, [like, like, cap])
          SELECT * FROM attack_groups
          WHERE name LIKE ? OR aliases LIKE ? OR description LIKE ?
          LIMIT #{cap}
        SQL

        { techniques: techniques, groups: groups }
      end

      # Accepts a STIX id, a Txxxx / Gxxxx external id, or a name fragment.
      def technique(id)
        found = @db.first_row("SELECT * FROM attack_techniques WHERE id = ?", [id])
        return found if found

        found = @db.first_row(<<~SQL, [id])
          SELECT t.* FROM attack_techniques t
          JOIN attack_external_refs r ON r.object_id = t.id
          WHERE r.external_id = ?
          LIMIT 1
        SQL
        return found if found

        @db.first_row("SELECT * FROM attack_techniques WHERE name LIKE ? LIMIT 1",
                      ["%#{id}%"])
      end

      # Same resolution rules as #technique, for intrusion sets.
      def group(id)
        found = @db.first_row("SELECT * FROM attack_groups WHERE id = ?", [id])
        return found if found

        found = @db.first_row(<<~SQL, [id])
          SELECT g.* FROM attack_groups g
          JOIN attack_external_refs r ON r.object_id = g.id
          WHERE r.external_id = ?
          LIMIT 1
        SQL
        return found if found

        @db.first_row(<<~SQL, ["%#{id}%", "%#{id}%"])
          SELECT * FROM attack_groups
          WHERE name LIKE ? OR aliases LIKE ?
          LIMIT 1
        SQL
      end

      def techniques_for_group(group_id)
        @db.select_hashes(<<~SQL, [group_id])
          SELECT t.* FROM attack_techniques t
          JOIN attack_technique_groups l ON l.technique_id = t.id
          WHERE l.group_id = ?
          ORDER BY t.id
        SQL
      end

      def groups_for_technique(technique_id)
        @db.select_hashes(<<~SQL, [technique_id])
          SELECT g.* FROM attack_groups g
          JOIN attack_technique_groups l ON l.group_id = g.id
          WHERE l.technique_id = ?
          ORDER BY g.name
        SQL
      end

      def stats
        {
          techniques: @db.count("attack_techniques"),
          groups: @db.count("attack_groups"),
          mappings: @db.count("attack_technique_groups"),
          references: @db.count("attack_external_refs")
        }
      end
    end
  end
end
