# frozen_string_literal: true

require "test_helper"

class IndicatorTest < Minitest::Test
  def test_parses_plain_ipv4
    ind = Spectre::Models::Indicator.parse("1.2.3.4")
    assert_equal 4, ind.family
    refute ind.cidr?
    assert_equal "1.2.3.4", ind.to_s
    assert_equal 1_690_9060, ind.range_start_int
  end

  def test_rejects_garbage
    assert_raises(Spectre::InvalidIndicator) { Spectre::Models::Indicator.parse("not-an-ip") }
    assert_raises(Spectre::InvalidIndicator) { Spectre::Models::Indicator.parse("999.1.1.1") }
    assert_raises(Spectre::InvalidIndicator) { Spectre::Models::Indicator.parse("") }
  end

  def test_cidr_range_math
    ind = Spectre::Models::Indicator.parse("10.0.0.0/24")
    assert ind.cidr?
    assert_equal 10 * 256**3, ind.range_start_int
    assert_equal(10 * 256**3 + 255, ind.range_end_int)
    assert_equal "10.0.0.0/24", ind.to_s
  end

  def test_cover
    net = Spectre::Models::Indicator.parse("1.2.3.0/24")
    assert net.cover?("1.2.3.4")
    assert net.cover?(Spectre::Models::Indicator.parse("1.2.3.255"))
    refute net.cover?("1.2.4.4")
    refute net.cover?("2001:db8::1")
  end

  def test_ipv6_hex_range_is_fixed_width_and_ordered
    a = Spectre::Models::Indicator.parse("2001:db8::/32")
    b = Spectre::Models::Indicator.parse("2001:db9::/32")
    assert a.ipv6?
    assert_equal 6, a.family
    assert_equal 32, a.range_start_hex.length
    assert_operator a.range_start_hex, :<, a.range_end_hex
    assert_operator a.range_end_hex, :<, b.range_start_hex
    assert a.cover?("2001:db8::1")
    refute a.cover?("2001:db9::1")
  end

  def test_private_and_loopback
    assert Spectre::Models::Indicator.parse("192.168.1.10").private?
    assert Spectre::Models::Indicator.parse("10.1.2.3").private?
    assert Spectre::Models::Indicator.parse("127.0.0.1").private?
    refute Spectre::Models::Indicator.parse("8.8.8.8").private?
  end

  def test_value_equality
    a = Spectre::Models::Indicator.parse("1.2.3.4")
    b = Spectre::Models::Indicator.parse("1.2.3.4")
    assert_equal a, b
    assert_equal a.hash, b.hash
    assert_includes [b, Spectre::Models::Indicator.parse("9.9.9.9")], a
  end
end
