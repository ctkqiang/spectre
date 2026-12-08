# frozen_string_literal: true

require "test_helper"

class UiTest < Minitest::Test
  include SpectreTestHelpers

  def test_theme_strips_ansi_and_measures_visible_length
    theme = Spectre::UI::Theme.new(color: true, unicode: true)
    styled = theme.paint("MALICIOUS", :bold_red)

    assert_includes styled, "\e["
    assert_equal "MALICIOUS", theme.strip_ansi(styled)
    assert_equal 9, theme.visible_length(styled)
  end

  def test_theme_ascii_fallback_uses_plain_characters
    theme = Spectre::UI::Theme.new(color: false, unicode: false)
    ui = Spectre::UI::Renderer.new(theme: theme)

    bar = ui.score_bar(50, width: 10, level: :suspicious)
    assert_equal "#####-----  50/100", bar

    box = ui.panel(["hello"], title: "BOX", width: 30, indent: 0)
    assert_includes box, "+- BOX"
    assert_includes box, "| hello"
  end

  def test_panel_lines_have_uniform_visible_width_with_ansi
    theme = Spectre::UI::Theme.new(color: true, unicode: true)
    ui = Spectre::UI::Renderer.new(theme: theme)

    box = ui.panel(
      [
        "Target : #{theme.paint('1.2.3.4', :bold_white)}",
        "Status : #{ui.verdict_badge(:malicious)}",
        :divider,
        theme.paint("offline mode", :muted)
      ],
      title: theme.paint("TEST", :brand),
      right_title: ui.mode_badge(:offline),
      width: 60,
      indent: 0
    )

    widths = box.lines(chomp: true).map { |line| theme.visible_length(line) }
    assert_equal [60], widths.uniq
  end

  def test_unknown_command_suggests_close_match
    out = StringIO.new
    err = StringIO.new
    status = Spectre::Application::Main.new(["--no-color", "triag"], stdout: out, stderr: err).call

    assert_equal 2, status
    assert_includes err.string, "unknown command"
    assert_includes err.string, "Did you mean: triage"
  end

  def test_subcommand_help_exits_zero
    Dir.mktmpdir("spectre-help") do |dir|
      %w[triage sync].each do |cmd|
        out = StringIO.new
        err = StringIO.new
        status = Spectre::Application::Main.new(
          ["--data-dir", dir, "--no-color", cmd, "--help"],
          stdout: out, stderr: err
        ).call

        assert_equal 0, status, "expected #{cmd} --help to exit 0, stderr: #{err.string}"
        assert_includes out.string, "Usage: spectre #{cmd}"
      end
    end
  end

  def test_triage_compact_renders_batch_summary_table
    with_config do |config|
      ws = open_workspace(config)
      seed(ws, source: hostile_source(key: "feodo"), entries: [entry("203.0.113.7", note: "c2")])
      ws.close

      out = StringIO.new
      err = StringIO.new
      status = Spectre::Application::Main.new(
        ["--data-dir", config.data_dir, "--no-color", "triage", "--compact", "203.0.113.7", "192.168.1.1"],
        stdout: out, stderr: err
      ).call

      assert_equal 0, status, err.string
      assert_includes out.string, "Batch Triage Summary (2 targets)"
      assert_includes out.string, "203.0.113.7"
      assert_includes out.string, "192.168.1.1"
      assert_includes out.string, "Totals:"
    end
  end

  def test_interactive_mode_accepts_direct_ip_and_exits_cleanly
    with_config do |config|
      ws = open_workspace(config)
      seed(ws, source: hostile_source(key: "feodo"), entries: [entry("203.0.113.7", note: "c2")])
      ws.close

      out = StringIO.new
      err = StringIO.new
      input = StringIO.new("203.0.113.7\n0\n")

      status = Spectre::Application::Main.new(
        ["--data-dir", config.data_dir, "--no-color", "interactive"],
        stdout: out, stderr: err, stdin: input
      ).call

      assert_equal 0, status, err.string
      assert_includes out.string, "INTERACTIVE MODE"
      assert_includes out.string, "SPECTRE TRIAGE"
      assert_includes out.string, "203.0.113.7"
      assert_includes out.string, "SUSPICIOUS"
      assert_includes out.string, "Goodbye."
    end
  end
end
