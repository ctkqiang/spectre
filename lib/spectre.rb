# frozen_string_literal: true

require_relative "spectre/version"
require_relative "spectre/errors"
require_relative "spectre/config"
require_relative "spectre/ui/theme"
require_relative "spectre/ui/renderer"

require_relative "spectre/models/indicator"
require_relative "spectre/models/verdict"
require_relative "spectre/models/finding"
require_relative "spectre/models/geo_record"
require_relative "spectre/models/triage_result"

require_relative "spectre/store/schema"
require_relative "spectre/store/database"
require_relative "spectre/store/feed_repository"
require_relative "spectre/store/indicator_repository"
require_relative "spectre/store/enrichment_repository"
require_relative "spectre/store/attack_repository"
require_relative "spectre/store/workspace"

require_relative "spectre/services/http_client"
require_relative "spectre/services/dns"
require_relative "spectre/services/url_resolver"
require_relative "spectre/services/geo_ip"

require_relative "spectre/sources/base"
require_relative "spectre/sources/ip_lists"
require_relative "spectre/sources/spamhaus"
require_relative "spectre/sources/aggregators"
require_relative "spectre/sources/mitre_attack"
require_relative "spectre/sources/registry"

require_relative "spectre/triage/scorer"
require_relative "spectre/triage/engine"

require_relative "spectre/report/text_report"
require_relative "spectre/report/json_report"

require_relative "spectre/commands/base"
require_relative "spectre/commands/sync"
require_relative "spectre/commands/triage"
require_relative "spectre/commands/resolve"
require_relative "spectre/commands/db"
require_relative "spectre/commands/geo"
require_relative "spectre/commands/attack"
require_relative "spectre/commands/sources"
require_relative "spectre/commands/interactive"

require_relative "spectre/service/mitre_enterprise_attack"

require_relative "spectre/application"

module Spectre
  # Convenience entry point used by bin/console and by embedders:
  #   Spectre.call(["triage", "1.2.3.4"]) # => exit status
  def self.call(argv, stdout: $stdout, stderr: $stderr)
    Application::Main.new(argv, stdout: stdout, stderr: stderr).call
  end

  # Convert a URL (or hostname) to its primary IP address.
  #   Spectre.url_to_ip("https://example.com/path") # => "93.184.216.34"
  def self.url_to_ip(url, resolver: nil)
    Services::UrlResolver.url_to_ip(url, resolver: resolver)
  end

  # Convert a URL (or hostname) to all resolved IP addresses (IPv4 first).
  #   Spectre.url_to_ips("https://example.com") # => ["93.184.216.34", ...]
  def self.url_to_ips(url, resolver: nil)
    Services::UrlResolver.url_to_ips(url, resolver: resolver)
  end
end
