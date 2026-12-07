# frozen_string_literal: true

require "fileutils"

module Spectre
  # Runtime configuration for Spectre.
  #
  # Everything that touches the filesystem is resolved through this object so
  # tests (and air-gapped deployments) can point the tool at a different data
  # directory with SPECTRE_DATA_DIR.
  class Config
    DEFAULT_DATA_DIR      = "./data"
    DEFAULT_DB_NAME       = "ir_osint.sqlite3"
    DEFAULT_TIMEOUT       = 10
    DEFAULT_USER_AGENT    = "spectre-ir-osint/#{Spectre::VERSION} (offline-first IR triage)"
    DEFAULT_GEO_MIRROR    = "https://github.com/P3TERX/GeoLite.mmdb/releases/latest/download/GeoLite2-City.mmdb"
    DEFAULT_GEO_ASN_MIRROR = "https://github.com/P3TERX/GeoLite.mmdb/releases/latest/download/GeoLite2-ASN.mmdb"

    attr_reader :data_dir, :db_path, :timeout, :user_agent, :geo_city_path, :geo_asn_path,
                :kb_path, :geo_mirror, :geo_asn_mirror

    def initialize(data_dir: nil, timeout: DEFAULT_TIMEOUT, user_agent: DEFAULT_USER_AGENT)
      @data_dir       = File.expand_path(data_dir || ENV.fetch("SPECTRE_DATA_DIR", DEFAULT_DATA_DIR))
      @db_path        = File.join(@data_dir, DEFAULT_DB_NAME)
      @timeout        = Integer(timeout)
      @user_agent     = user_agent
      @geo_city_path  = File.join(@data_dir, "mmdb", "GeoLite2-City.mmdb")
      @geo_asn_path   = File.join(@data_dir, "mmdb", "GeoLite2-ASN.mmdb")
      @kb_path        = File.join(@data_dir, "kb", "enterprise-attack.json")
      @geo_mirror     = ENV.fetch("SPECTRE_GEO_MIRROR", DEFAULT_GEO_MIRROR)
      @geo_asn_mirror = ENV.fetch("SPECTRE_GEO_ASN_MIRROR", DEFAULT_GEO_ASN_MIRROR)
    end

    def ensure_directories!
      FileUtils.mkdir_p(File.dirname(@db_path))
      FileUtils.mkdir_p(File.join(@data_dir, "mmdb"))
      FileUtils.mkdir_p(File.join(@data_dir, "kb"))
      self
    end

    # Local geolocation is only usable when the operator placed the .mmdb
    # files there. We never silently download them during a triage.
    def geo_city?
      File.file?(@geo_city_path)
    end

    def geo_asn?
      File.file?(@geo_asn_path)
    end
  end
end
