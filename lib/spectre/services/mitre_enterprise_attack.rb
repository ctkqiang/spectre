# frozen_string_literal: true

# Legacy duplicate of lib/spectre/service/mitre_enterprise_attack.rb.
# Kept so `require "spectre/services/mitre_enterprise_attack"` keeps working;
# the implementation (Spectre::Service::MITREEnterpriseAttack) lives next to
# the other service objects in ../service/.
require_relative "../service/mitre_enterprise_attack"
