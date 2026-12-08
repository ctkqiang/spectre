# frozen_string_literal: true

require_relative "spectre/version"
require_relative "spectre/errors"
require_relative "spectre/config"
require_relative "spectre/ui/theme"
require_relative "spectre/ui/renderer"

require_relative "spectre/models/indicator"
require_relative "spectre/models/ioc"
require_relative "spectre/models/verdict"
require_relative "spectre/models/finding"
require_relative "spectre/models/geo_record"
require_relative "spectre/models/triage_result"

require_relative "spectre/store/schema"
require_relative "spectre/store/database"
require_relative "spectre/store/feed_repository"
require_relative "spectre/store/indicator_repository"
require_relative "spectre/store/ioc_repository"
require_relative "spectre/store/enrichment_repository"
require_relative "spectre/store/attack_repository"
require_relative "spectre/store/allowlist_repository"
require_relative "spectre/store/custom_feed_repository"
require_relative "spectre/store/case_repository"
require_relative "spectre/store/watchlist_repository"
require_relative "spectre/store/history_repository"
require_relative "spectre/store/workspace"

require_relative "spectre/services/defang"
require_relative "spectre/services/benign_context"
require_relative "spectre/services/http_client"
require_relative "spectre/services/dns"
require_relative "spectre/services/live_enrichment"
require_relative "spectre/services/url_resolver"
require_relative "spectre/services/geo_ip"
require_relative "spectre/services/ioc_extractor"
require_relative "spectre/services/email_parser"
require_relative "spectre/services/log_parser"
require_relative "spectre/services/rule_exporter"

require_relative "spectre/sources/base"
require_relative "spectre/sources/custom_source"
require_relative "spectre/sources/ip_lists"
require_relative "spectre/sources/spamhaus"
require_relative "spectre/sources/aggregators"
require_relative "spectre/sources/multi_type"
require_relative "spectre/sources/c2_feeds"
require_relative "spectre/sources/phishing_urls"
require_relative "spectre/sources/scanner_edge"
require_relative "spectre/sources/feed_directories"
require_relative "spectre/sources/mitre_attack"
require_relative "spectre/sources/registry"

require_relative "spectre/triage/scorer"
require_relative "spectre/triage/attack_mapper"
require_relative "spectre/triage/engine"

require_relative "spectre/ui"
require_relative "spectre/report/text_report"
require_relative "spectre/report/json_report"
require_relative "spectre/report/formats"

require_relative "spectre/commands/base"
require_relative "spectre/commands/sync"
require_relative "spectre/commands/triage"
require_relative "spectre/commands/hunt"
require_relative "spectre/commands/sweep"
require_relative "spectre/commands/email"
require_relative "spectre/commands/log"
require_relative "spectre/commands/resolve"
require_relative "spectre/commands/cve"
require_relative "spectre/commands/catalog"
require_relative "spectre/commands/allowlist"
require_relative "spectre/commands/feeds"
require_relative "spectre/commands/case"
require_relative "spectre/commands/watch"
require_relative "spectre/commands/retrohunt"
require_relative "spectre/commands/timeline"
require_relative "spectre/commands/export_rules"
require_relative "spectre/commands/defang"
require_relative "spectre/commands/doctor"
require_relative "spectre/commands/serve"
require_relative "spectre/commands/db"
require_relative "spectre/commands/geo"
require_relative "spectre/commands/attack"
require_relative "spectre/commands/sources"
require_relative "spectre/commands/interactive"

require_relative "spectre/services/mitre_enterprise_attack"

require_relative "spectre/application"

module Spectre
  # Convenience entry point used by bin/console and by embedders:
  #   Spectre.call(["triage", "1.2.3.4"]) # => exit status
  def self.call(argv, stdout: $stdout, stderr: $stderr, stdin: $stdin)
    Application::Main.new(argv, stdout: stdout, stderr: stderr, stdin: stdin).call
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
