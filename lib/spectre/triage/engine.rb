# frozen_string_literal: true

require "time"

module Spectre
  module Triage
    # Offline-first triage pipeline.
    #
    # Order of operations (and the OPSEC rule behind it):
    #   1. parse + validate the target
    #   2. local indicator correlation      <- always, indexed range scan
    #   3. local .mmdb geolocation          <- always, disk only
    #   4. previously cached live answers   <- always, disk only
    #   5. live RDAP / PTR / Team Cymru     <- ONLY when --live was passed
    #
    # Nothing before step 5 touches the network, so a default triage cannot
    # leak the investigated IP to any third party.
    class Engine
      attr_reader :workspace, :config, :scorer

      def initialize(workspace:, config:, scorer: Scorer.new, geo_ip: nil, url_resolver: nil)
        @workspace = workspace
        @config = config
        @scorer = scorer
        @geo_ip = geo_ip || Services::GeoIp.new(
          city_path: config.geo_city_path,
          asn_path: config.geo_asn_path
        )
        @url_resolver = url_resolver || Services::UrlResolver.new
      end

      # @param target [String] a single IPv4/IPv6 address or URL (converted to IP)
      # @param live [Boolean] opt-in network enrichment
      # @param refresh [Boolean] re-query even when a fresh cached answer exists
      # @param source_url [String, nil] optional original URL when pre-resolved by caller
      # @param resolved_ips [Array<String>, nil] optional full list of IPs resolved from source_url
      # @return [Spectre::Models::TriageResult]
      def call(target, live: false, refresh: false, source_url: nil, resolved_ips: nil)
        started = monotonic_ms
        indicator, url_origin, all_ips = parse_target(target, source_url: source_url, resolved_ips: resolved_ips)

        result = Models::TriageResult.new(
          indicator: indicator,
          geo: Models::GeoRecord.new,
          mode: live ? :live : :offline,
          source_url: url_origin,
          resolved_ips: all_ips
        )

        if url_origin && all_ips.size > 1 && source_url.nil?
          result.add_warning(
            "URL #{url_origin} resolved to #{all_ips.size} IPs (#{all_ips.join(', ')}); " \
            "triaged #{indicator} (use --all-ips to triage all)"
          )
        end

        warn_if_cache_empty(result)
        result.findings.concat(findings_for(indicator)) unless indicator.private?
        enrich_locally(indicator, result)
        enrich_live(indicator, result, refresh: refresh) if live && !indicator.private?
        score(result)

        result.elapsed_ms = monotonic_ms - started
        result
      end

      private

      def parse_target(target, source_url: nil, resolved_ips: nil)
        indicator = Models::Indicator.parse(target)
        raise UsageError, "triage takes a single IP address, got #{target.inspect}" if indicator.cidr?

        [indicator, source_url, resolved_ips || []]
      rescue InvalidIndicator
        raise unless @url_resolver.url?(target)

        ips = @url_resolver.resolve_all(target)
        indicator = Models::Indicator.parse(ips.first)
        [indicator, target.to_s.strip, ips]
      end

      def findings_for(indicator)
        workspace.indicators.find_covering(indicator.to_s).map do |row|
          Models::Finding.new(
            indicator: indicator,
            feed_key: row["feed_key"],
            feed_name: row["feed_name"],
            feed_url: row["feed_url"],
            category: row["category"].to_sym,
            weight: row["weight"].to_i,
            raw_score: row["raw_score"],
            note: row["note"],
            first_seen: row["first_seen"],
            last_seen: row["last_seen"]
          )
        end
      end

      # Disk-only enrichment: .mmdb files + answers cached by an earlier
      # --live run of this same tool.
      def enrich_locally(indicator, result)
        geo = result.geo

        if @geo_ip.available?
          begin
            @geo_ip.lookup(indicator.to_s, geo)
          rescue Services::GeoIp::MissingDatabase => e
            result.add_warning(e.message)
          end
        else
          result.add_warning("no local .mmdb databases (run: spectre geo import <file>)")
        end

        cached = workspace.enrichment.get(indicator.to_s)
        return if cached.nil?

        geo.ptr ||= cached["ptr"]
        geo.rdap_handle ||= cached["rdap_handle"]
        geo.rdap_country ||= cached["rdap_country"]
        geo.rdap_created ||= cached["rdap_created"]
        geo.rdap_updated ||= cached["rdap_updated"]
        geo.network ||= cached["network"]
        geo.asn ||= cached["asn"]
        geo.asn_organization ||= cached["asn_org"]
        geo.sources << "cache"
        result.enriched_at = cached["fetched_at"]
      end

      # Opt-in network enrichment. Every failure degrades to a warning; the
      # triage always produces a report.
      def enrich_live(indicator, result, refresh: false)
        ip = indicator.to_s
        cached = workspace.enrichment.get(ip)

        # A fresh cached answer satisfies --live without opening a socket:
        # the investigated IP is not re-disclosed to RDAP/DNS on every run.
        # `--refresh` forces a real lookup.
        if cached && !refresh
          result.add_warning("live data served from local cache (#{cached['fetched_at']}); use --refresh to re-query")
          return
        end

        http = Services::HttpClient.new(timeout: config.timeout, user_agent: config.user_agent)
        saved = {
          ptr: cached&.dig("ptr"),
          rdap_json: cached&.dig("rdap"),
          rdap_handle: cached&.dig("rdap_handle"),
          rdap_country: cached&.dig("rdap_country"),
          rdap_created: cached&.dig("rdap_created"),
          rdap_updated: cached&.dig("rdap_updated"),
          network: cached&.dig("network"),
          asn: cached&.dig("asn"),
          asn_org: cached&.dig("asn_org")
        }

        begin
          rdap = Services::RdapClient.new(http: http).lookup(ip)
          result.geo.rdap_handle = rdap[:handle]
          result.geo.rdap_country = rdap[:country]
          result.geo.rdap_created = rdap[:created]
          result.geo.rdap_updated = rdap[:updated]
          result.geo.network ||= rdap[:network]
          result.geo.sources << "rdap"
          saved[:rdap_json] = rdap[:raw]
          saved[:rdap_handle] = rdap[:handle]
          saved[:rdap_country] = rdap[:country]
          saved[:rdap_created] = rdap[:created]
          saved[:rdap_updated] = rdap[:updated]
          saved[:network] ||= rdap[:network]
        rescue StandardError => e
          result.add_warning("RDAP: #{e.message}")
        end

        begin
          ptr = Services::PtrResolver.new.resolve(ip)
          if ptr
            result.geo.ptr = ptr
            result.geo.sources << "ptr"
            saved[:ptr] = ptr
          end
        rescue StandardError => e
          result.add_warning("PTR: #{e.message}")
        end

        begin
          asn = Services::AsnResolver.new.resolve(ip)
          result.geo.asn = asn[:asn]
          result.geo.country_code ||= asn[:cc]
          result.geo.network ||= asn[:prefix]
          result.geo.sources << "cymru"
          saved[:asn] = asn[:asn]
          saved[:asn_org] = asn[:as_name]
          saved[:network] ||= asn[:prefix]
          workspace.enrichment.put_asn(asn[:prefix], asn[:asn], asn[:as_name], asn[:cc])
        rescue StandardError => e
          result.add_warning("ASN: #{e.message}")
        end

        workspace.enrichment.put(ip, saved)
        result.enriched_at = Time.now.utc.strftime("%Y-%m-%d %H:%M:%S")
      end

      def score(result)
        if result.private?
          result.score = 0
          result.verdict = Models::Verdict.unknown
          result.reasons = ["private/reserved address — external feeds do not apply"]
          return
        end

        outcome = scorer.score(result.findings)
        result.score = outcome[:score]
        result.verdict = outcome[:verdict]
        result.reasons = outcome[:reasons]
      end

      def warn_if_cache_empty(result)
        return if workspace.db.any_row?("indicators")

        result.add_warning("indicator cache is empty — run `spectre sync` first")
      end

      def monotonic_ms
        Process.clock_gettime(Process::CLOCK_MONOTONIC) * 1000
      end
    end
  end
end
