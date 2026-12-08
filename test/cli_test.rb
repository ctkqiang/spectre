# frozen_string_literal: true

require "test_helper"

class CliTest < Minitest::Test
  include SpectreTestHelpers

  def run_cli(argv)
    out = StringIO.new
    err = StringIO.new
    status = Spectre::Application::Main.new(argv, stdout: out, stderr: err).call
    [status, out.string, err.string]
  end

  def test_version
    status, out, = run_cli(["--version"])
    assert_equal 0, status
    assert_includes out, Spectre::VERSION
  end

  def test_bare_invocation_prints_help
    status, out, = run_cli([])
    assert_equal 0, status
    assert_includes out, "offline-first incident response OSINT triage"
  end

  def test_unknown_command_is_a_usage_error
    status, _out, err = run_cli(["frobnicate"])
    assert_equal 2, status
    assert_includes err, "unknown command"
  end

  def test_unknown_flag_is_a_usage_error
    status, _out, err = run_cli(["triage", "--bogus"])
    assert_equal 2, status
    assert_includes err, "invalid option"
  end

  def test_sources_lists_every_registered_source
    Dir.mktmpdir("spectre-cli") do |dir|
      status, out, = run_cli(["--data-dir", dir, "sources"])
      assert_equal 0, status
      Spectre::Sources::Registry.keys.each { |key| assert_includes out, key }
    end
  end

  def test_triage_json_output_on_an_empty_cache
    Dir.mktmpdir("spectre-cli") do |dir|
      status, out, err = run_cli(["--data-dir", dir, "triage", "203.0.113.5", "--format", "json"])
      assert_equal 0, status, err

      payload = JSON.parse(out)
      assert_equal "spectre.triage.v1", payload["schema"]
      assert_equal "203.0.113.5", payload["ip"]
      assert_equal "offline", payload["mode"]
      assert_equal "unknown", payload["verdict"]
      assert_equal [], payload["findings"]
      assert(payload["warnings"].any? { |w| w.include?("spectre sync") })
    end
  end

  def test_triage_rejects_a_cidr_target
    Dir.mktmpdir("spectre-cli") do |dir|
      status, _out, err = run_cli(["--data-dir", dir, "triage", "10.0.0.0/8"])
      assert_equal 2, status
      assert_includes err, "single IP"
    end
  end

  def test_fail_on_flag_sets_exit_status
    Dir.mktmpdir("spectre-cli") do |dir|
      # no cache -> unknown -> below the requested threshold
      status, = run_cli(["--data-dir", dir, "triage", "203.0.113.5",
                         "--format", "json", "--fail-on", "low"])
      assert_equal 0, status
    end
  end

  def test_db_path_and_stats
    Dir.mktmpdir("spectre-cli") do |dir|
      status, out, = run_cli(["--data-dir", dir, "db", "path"])
      assert_equal 0, status
      assert_includes out, dir

      status, out, = run_cli(["--data-dir", dir, "db", "stats"])
      assert_equal 0, status
      assert_includes out, "LOCAL CACHE STATS"
      assert_match(/indicators\s*:\s*0/, out)
    end
  end

  def test_db_reset_requires_confirmation
    Dir.mktmpdir("spectre-cli") do |dir|
      run_cli(["--data-dir", dir, "db", "stats"]) # creates the database
      db = File.join(dir, "ir_osint.sqlite3")
      assert File.file?(db)

      status, _out, err = run_cli(["--data-dir", dir, "db", "reset"])
      assert_equal 2, status
      assert_includes err, "--yes"
      assert File.file?(db), "database must survive an unconfirmed reset"

      status, out, = run_cli(["--data-dir", dir, "db", "reset", "--yes"])
      assert_equal 0, status
      assert_includes out, "removed"
      refute File.file?(db)
    end
  end

  def test_attack_search_without_kb_is_graceful
    Dir.mktmpdir("spectre-cli") do |dir|
      status, out, = run_cli(["--data-dir", dir, "attack", "search", "phishing"])
      assert_equal 0, status
      assert_includes out, "no match"
    end
  end
end
