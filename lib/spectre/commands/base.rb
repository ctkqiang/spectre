# frozen_string_literal: true

module Spectre
  module Commands
    # Base class for every `spectre <subcommand>`.
    #
    # Commands are plain objects: they receive their IO streams and the config
    # through the constructor so the whole CLI can be driven from tests without
    # touching real stdout or the real data directory.
    class Base
      attr_reader :config, :stdout, :stderr, :stdin, :options, :theme, :ui

      def initialize(config:, stdout: $stdout, stderr: $stderr, stdin: $stdin, options: {})
        @config = config
        @stdout = stdout
        @stderr = stderr
        @stdin = stdin
        @options = options
        @theme = UI::Theme.new(io: stdout, color: options[:color])
        @ui = UI::Renderer.new(theme: @theme)
      end

      # @return [Integer] process exit status
      def run(_argv)
        raise NotImplementedError, "#{self.class} must implement #run"
      end

      protected

      def workspace
        @workspace ||= Store::Workspace.new(config).open
      end

      def say(message = "")
        stdout.puts(message)
      end

      def warn(message)
        err_theme = UI::Theme.new(io: stderr, color: options[:color])
        prefix = err_theme.paint("spectre:", :bold_yellow)
        stderr.puts("#{prefix} #{message}")
      end

      def error!(message)
        raise UsageError, message
      end
    end
  end
end
