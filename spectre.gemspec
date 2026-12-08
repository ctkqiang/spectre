# frozen_string_literal: true

require_relative "lib/spectre/version"

Gem::Specification.new do |spec|
  spec.name = "spectre"
  spec.version = Spectre::VERSION
  spec.authors = ["哪吒网络安全的钟智强"]
  spec.email = ["johnmelodymel@qq.com"]

  spec.summary = "Offline-first incident response OSINT triage CLI"
  spec.description = "Keyless, offline-first IR OSINT tool: sync free threat feeds " \
                     "into SQLite, correlate IPs against local caches and MaxMind " \
                     "databases, and opt into live RDAP / PTR / Team Cymru enrichment " \
                     "only when --live is passed."
  spec.homepage = "https://github.com/johnmelodyme/spectre"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.2.0"

  spec.metadata["homepage_uri"] = spec.homepage
  spec.metadata["source_code_uri"] = spec.homepage
  spec.metadata["changelog_uri"] = "#{spec.homepage}/blob/main/CHANGELOG.md"
  spec.metadata["rubygems_mfa_required"] = "true"

  # Specify which files should be added to the gem when it is released.
  # The `git ls-files -z` loads the files in the RubyGem that have been added into git.
  gemspec = File.basename(__FILE__)
  spec.files = IO.popen(%w[git ls-files -z], chdir: __dir__, err: IO::NULL) do |ls|
    ls.readlines("\x0", chomp: true).reject do |f|
      (f == gemspec) ||
        f.start_with?(*%w[bin/ test/ spec/ features/ .git appveyor Gemfile])
    end
  end
  spec.bindir = "exe"
  spec.executables = spec.files.grep(%r{\Aexe/}) { |f| File.basename(f) }
  spec.require_paths = ["lib"]

  spec.add_dependency "sqlite3", "~> 1.7"
  spec.add_dependency "maxminddb", "~> 0.1"
  spec.add_dependency "csv", "~> 3.0"

  spec.add_development_dependency "minitest", "~> 5.16"
  spec.add_development_dependency "rake", "~> 13.0"
end
