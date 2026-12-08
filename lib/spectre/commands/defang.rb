# frozen_string_literal: true

module Spectre
  module Commands
    # `spectre defang [text ...]` and `spectre refang [text ...]`
    class Defang < Base
      def initialize(mode: :defang, **kwargs)
        super(**kwargs)
        @mode = mode
      end

      def run(argv)
        text = if argv.any?
                 argv.join("\n")
               elsif !stdin.tty?
                 stdin.read.to_s
               else
                 error!("usage: spectre #{@mode} <text> [...] (or pipe via stdin)")
               end

        output = @mode == :refang ? Services::Defang.refang(text) : Services::Defang.defang(text)
        stdout.puts(output.chomp)
        0
      end
    end

    class Refang < Defang
      def initialize(**kwargs)
        super(mode: :refang, **kwargs)
      end
    end
  end
end
