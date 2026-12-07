# frozen_string_literal: true

require "test_helper"

class TestSpectre < Minitest::Test
  def test_that_it_has_a_version_number
    refute_nil ::Spectre::VERSION
  end

  def test_library_exposes_the_public_entry_point
    assert_respond_to Spectre, :call
  end

  def test_mitre_service_facade_is_loadable
    service = Spectre::Services::MITREEnterpriseAttack
    assert_includes service.instance_methods, :search
    assert_includes service.instance_methods, :stats
    assert_includes Spectre::Services.constants, :MITRE
  end
end
