# frozen_string_literal: true

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)
require "spectre"

require "minitest/autorun"
require "tmpdir"
require "fileutils"
require "stringio"

module SpectreTestHelpers
  FakeSource = Struct.new(:key, :name, :url, :kind, :category, :weight, keyword_init: true)

  # Runs a block with an isolated data directory that is deleted afterwards.
  def with_config
    Dir.mktmpdir("spectre-test") do |dir|
      config = Spectre::Config.new(data_dir: dir)
      config.ensure_directories!
      yield config
    end
  end

  def open_workspace(config)
    Spectre::Store::Workspace.new(config).open
  end

  def entry(value, score: nil, note: nil)
    Spectre::Sources::Entry.new(value: value, score: score, note: note)
  end

  # Seeds feeds/indicators directly through the repositories — no network.
  def seed(workspace, source:, entries:)
    feed = workspace.feeds.register(source)
    workspace.indicators.replace_for_feed(feed.id, entries)
    feed
  end

  def hostile_source(key: "test_feed", weight: 40)
    FakeSource.new(key: key, name: "Test Feed", url: "https://example.invalid/list.txt",
                   kind: :ip, category: :hostile, weight: weight)
  end
end
