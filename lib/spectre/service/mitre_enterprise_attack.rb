# frozen_string_literal: true

module Spectre
  module Service
    # Facade over the locally cached MITRE ATT&CK Enterprise knowledge base.
    #
    # Kept for backwards compatibility with the original project layout: the
    # actual ingestion lives in Spectre::Sources::MITREAttack and the storage
    # in Spectre::Store::AttackRepository.
    class MITREEnterpriseAttack
      attr_reader :repository

      def initialize(repository)
        @repository = repository
      end

      # Build the facade directly on top of an open workspace.
      def self.open(config = Config.new)
        workspace = Store::Workspace.new(config).open
        new(workspace.attack)
      end

      def stats = repository.stats
      def search(query, limit: 25) = repository.search(query, limit: limit)
      def technique(id) = repository.technique(id)
      def group(id) = repository.group(id)
      def techniques_for_group(group_id) = repository.techniques_for_group(group_id)
      def groups_for_technique(technique_id) = repository.groups_for_technique(technique_id)

      def loaded?
        stats[:techniques].positive?
      end
    end

    # Backwards-compatible alias (the original class name in this file).
    MITRE = MITREEnterpriseAttack
  end
end
