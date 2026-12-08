# frozen_string_literal: true

require "digest"
require "time"

module Spectre
  module Triage
    # Offline-first multi-IOC triage pipeline.
    #
    # Supports IPv4, IPv6, URLs, domains, file hashes (MD5/SHA1/SHA256),
    # JA3 fingerprints, CVEs (CISA KEV), and URI paths.
    #
    # Order of operations (and the OPSEC rule behind it):
    #   1. parse + classify the target (IP or non-IP IOC)
    #   2. local allowlist & benign context lookup  <- always, disk/memory only
    #   3. local indicator & IOC correlation        <- always, indexed SQLite scan
    #   4. local .mmdb geolocation + cached live    <- always, disk only
    #   5. ATT&CK technique mapping                 <- always, local KB/fallback
    #   6. live RDAP / PTR / ASN / DNS / TLS / RPKI <- ONLY when --live was passed
    class Engine
      STALE_DAYS = 7

      attr_reader :workspace, :config, :scorer

      def initialize(workspace:, config:, scorer: Scorer.new, geo_ip: nil,
                     url_resolver: nil, benign_context: nil, attack_mapper: nil)
        @workspace      = workspace
        @config         = config
        @scorer         = scorer
        @geo_ip         = geo_ip || Services::GeoIp.new(
          city_path: config.geo_city_path,
          asn_path: config.geo_asn_path
        )
        @url_resolver   = url_resolver || Services::UrlResolver.new
        @benign_context = benign_context || Services::BenignContext.new
        @attack_mapper  = attack_mapper
      end

      # @param target [String] IP, URL, domain, hash (md5/sha1/sha256), ja3, cve, or uri_path
      # @param live [Boolean] opt-in network enrichment
      # @param refresh [Boolean] re-query even when a fresh cached answer exists
      # @param resolve [Symbol, Boolean] :auto (default), true, or false (--no-resolve)
      # @param type_hint [Symbol, String, nil] optional explicit IOC type (e.g. :ja3)
      # @param record_history [Boolean] persist snapshot in triage_history
      # @return [Spectre::Models::TriageResult]
      def call(target, live: false, refresh: false, source_url: nil, resolved_ips: nil,
               resolve: :auto, type_hint: nil, record_history: true)
        started = monotonic_ms
        parsed = parse_target(target, source_url: source_url, resolved_ips: resolved_ips,
                                      resolve: resolve, live: live, type_hint: type_hint)

        result = Models::TriageResult.new(
          indicator: parsed[:indicator],
          ioc_type: parsed[:ioc_type],
          geo: parsed[:ioc_type] == :ip ? Models::GeoRecord.new : nil,
          mode: live ? :live : :offline,
          source_url: parsed[:source_url],
          resolved_ips: parsed[:resolved_ips]
        )

        parsed[:warnings].each { |w| result.add_warning(w) }

        if parsed[:source_url] && parsed[:resolved_ips].size > 1 && source_url.nil?
          result.add_warning(
            "URL #{parsed[:source_url]} resolved to #{parsed[:resolved_ips].size} IPs " \
            "(#{parsed[:resolved_ips].join(', ')}); triaged #{parsed[:indicator]} (use --all-ips to triage all)"
          )
        end

        warn_if_cache_empty(result)
        warn_if_feeds_stale(result)

        correlate_local(parsed, result)
        attach_benign_context(parsed, result)
        check_allowlist(parsed, result)

        if result.ip?
          enrich_locally(parsed[:indicator], result)
          enrich_live(parsed[:indicator], result, refresh: refresh) if live && !result.private?
        else
          load_cached_extras(result.target, result)
          enrich_live_ioc(parsed, result, refresh: refresh) if live
        end

        score(result)
        result.attack_techniques = attack_mapper.map(result.findings)
        result.elapsed_ms = monotonic_ms - started

        record_triage_history(result) if record_history
        result
      end

      # Hash a local file (MD5, SHA1, SHA256) and triage all 3 hashes offline.
      def call_file(path, live: false, record_history: true)
        raise UsageError, "file not found: #{path}" unless File.file?(path)

        started = monotonic_ms
        sha256 = Digest::SHA256.file(path).hexdigest
        sha1   = Digest::SHA1.file(path).hexdigest
        md5    = Digest::MD5.file(path).hexdigest

        ioc = Models::Ioc.new(type: :sha256, value: sha256, raw: path)
        result = Models::TriageResult.new(
          indicator: ioc,
          ioc_type: :sha256,
          mode: live ? :live : :offline,
          source_url: "file://#{File.expand_path(path)}"
        )

        warn_if_cache_empty(result)
        seen = {}
        [[sha256, %i[sha256 hash]], [sha1, %i[sha1 hash]], [md5, %i[md5 hash]]].each do |digest, types|
          types.each do |t|
            workspace.iocs.find(digest, type: t).each do |row|
              k = [row["feed_key"], row["ioc_type"], row["indicator"]]
              next if seen[k]

              seen[k] = true
              f = build_ioc_finding(row)
              result.findings << f if f
            end
          end
        end

        result.live_extras["file_hashes"] = {
          "path" => File.expand_path(path),
          "size" => File.size(path),
          "md5" => md5,
          "sha1" => sha1,
          "sha256" => sha256
        }

        allow = workspace.allowlist.match(sha256, type: :sha256) ||
                workspace.allowlist.match(md5, type: :md5) ||
                workspace.allowlist.match(sha1, type: :sha1)
        result.allowlisted = allow if allow

        score(result)
        result.attack_techniques = attack_mapper.map(result.findings)
        result.elapsed_ms = monotonic_ms - started
        record_triage_history(result) if record_history
        result
      end

      private

      def parse_target(target, source_url: nil, resolved_ips: nil, resolve: :auto, live: false, type_hint: nil)
        warnings = []

        # 1. Explicit IP check first (preserves exact error message on CIDRs)
        if type_hint.nil? || %i[ip cidr].include?(type_hint.to_sym)
          begin
            indicator = Models::Indicator.parse(target)
            raise UsageError, "triage takes a single IP address, got #{target.inspect} (use `spectre sweep` for CIDRs)" if indicator.cidr?

            return {
              indicator: indicator,
              ioc_type: :ip,
              source_url: source_url,
              resolved_ips: resolved_ips || [],
              warnings: warnings
            }
          rescue InvalidIndicator
            raise if type_hint && %i[ip cidr].include?(type_hint.to_sym)
          end
        end

        # 2. Parse as general IOC (CVE, hash, JA3, URI path, URL, domain)
        ioc = Models::Ioc.parse(target, hint: type_hint)
        raise UsageError, "triage takes a single IP address, got #{target.inspect} (use `spectre sweep` for CIDRs)" if ioc.cidr?

        # 3. URL / domain handling: resolve to IP when requested or for URLs in :auto mode
        should_resolve = case resolve
                         when false then false
                         when true  then ioc.url? || ioc.domain?
                         else            ioc.url? || (ioc.domain? && live)
                         end

        if should_resolve && @url_resolver.url?(target)
          begin
            ips = @url_resolver.resolve_all(target)
            indicator = Models::Indicator.parse(ips.first)
            return {
              indicator: indicator,
              ioc_type: :ip,
              source_url: target.to_s.strip,
              resolved_ips: ips,
              warnings: warnings
            }
          rescue ResolutionError => e
            warnings << "DNS resolution skipped (#{e.message}); correlated locally against IOC cache"
          end
        end

        {
          indicator: ioc,
          ioc_type: ioc.type,
          source_url: source_url,
          resolved_ips: resolved_ips || [],
          warnings: warnings
        }
      end

      def correlate_local(parsed, result)
        case parsed[:ioc_type]
        when :ip
          result.findings.concat(findings_for(parsed[:indicator])) unless parsed[:indicator].private?
          result.findings.concat(ioc_findings_for_url(parsed[:source_url])) if parsed[:source_url]
        when :url
          result.findings.concat(ioc_findings_for_url(parsed[:indicator].to_s))
        when :domain
          result.findings.concat(ioc_findings_for_domain(parsed[:indicator].to_s))
        when :md5, :ja3
          result.findings.concat(ioc_findings_for_types(parsed[:indicator].to_s, %i[md5 ja3 hash]))
        when :sha256, :sha1, :hash
          result.findings.concat(ioc_findings_for_types(parsed[:indicator].to_s, [parsed[:ioc_type], :hash].uniq))
        when :cve
          result.findings.concat(ioc_findings_for_cve(parsed[:indicator].to_s))
        when :uri_path
          result.findings.concat(ioc_findings_for_types(parsed[:indicator].to_s, %i[uri_path]))
        else
          result.findings.concat(ioc_findings_for_types(parsed[:indicator].to_s, [parsed[:ioc_type]]))
        end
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

      def ioc_findings_for_url(url_origin)
        workspace.iocs.find_for_url(url_origin).filter_map { |row| build_ioc_finding(row) }
      end

      def ioc_findings_for_domain(domain)
        workspace.iocs.find_domain(domain).filter_map { |row| build_ioc_finding(row) }
      end

      def ioc_findings_for_types(value, types)
        seen = {}
        types.flat_map do |t|
          workspace.iocs.find(value, type: t).filter_map do |row|
            k = [row["feed_key"], row["ioc_type"], row["indicator"]]
            next if seen[k]

            seen[k] = true
            build_ioc_finding(row)
          end
        end
      end

      def ioc_findings_for_cve(cve)
        workspace.iocs.find(cve, type: :cve).map do |row|
          weight = row["weight"].to_i
          if weight <= 0 && row["feed_key"] == "cisa_kev"
            weight = row["note"].to_s.include?("[ransomware]") ? 75 : 60
          end
          Models::Finding.new(
            indicator: row["indicator"],
            feed_key: row["feed_key"],
            feed_name: row["feed_name"],
            feed_url: row["feed_url"],
            category: row["category"].to_sym,
            weight: weight,
            raw_score: row["raw_score"],
            note: row["note"],
            first_seen: row["first_seen"],
            last_seen: row["last_seen"]
          )
        end
      end

      def build_ioc_finding(row)
        weight = row["weight"].to_i
        return nil if weight <= 0

        Models::Finding.new(
          indicator: row["indicator"],
          feed_key: row["feed_key"],
          feed_name: row["feed_name"],
          feed_url: row["feed_url"],
          category: row["category"].to_sym,
          weight: weight,
          raw_score: row["raw_score"],
          note: row["note"],
          first_seen: row["first_seen"],
          last_seen: row["last_seen"]
        )
      end

      def attach_benign_context(parsed, result)
        ctx = @benign_context.lookup(result.target, type: result.ioc_type)
        ctx ||= @benign_context.lookup(parsed[:source_url], type: :url) if parsed[:source_url]
        result.benign_context = ctx if ctx
      end

      def check_allowlist(parsed, result)
        hit = workspace.allowlist.match(result.target, type: result.ioc_type)
        if hit.nil? && parsed[:source_url]
          host = begin
            Services::UrlResolver.extract_host(parsed[:source_url])
          rescue InvalidIndicator
            nil
          end
          hit = workspace.allowlist.match(parsed[:source_url], type: :url) ||
                (host && workspace.allowlist.match(host, type: :domain))
        end
        result.allowlisted = hit if hit
      end

      # Disk-only enrichment: .mmdb files + answers cached by an earlier --live run.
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
        if cached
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

        load_cached_extras(indicator.to_s, result)
      end

      def load_cached_extras(key, result)
        extras = workspace.enrichment.all_extras(key)
        result.live_extras.merge!(extras) unless extras.empty?
      end

      # Opt-in network enrichment for IPs.
      def enrich_live(indicator, result, refresh: false)
        ip = indicator.to_s
        cached = workspace.enrichment.get(ip)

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

        # Expanded live BGP/RPKI check (when Services::BgpRpkiClient is loaded)
        if defined?(Services::BgpRpkiClient) && saved[:asn] && saved[:network]
          begin
            rpki = Services::BgpRpkiClient.new(http: http).lookup(asn: saved[:asn], prefix: saved[:network])
            if rpki
              result.live_extras["bgp_rpki"] = rpki
              workspace.enrichment.put_extra(ip, "bgp_rpki", rpki)
            end
          rescue StandardError => e
            result.add_warning("RPKI: #{e.message}")
          end
        end

        # If target came from a URL, also run domain DNS/TLS enrichment when live
        if result.source_url
          host = begin
            Services::UrlResolver.extract_host(result.source_url)
          rescue InvalidIndicator
            nil
          end
          enrich_host_extras(host, ip, http, result, refresh: refresh) if host && host != ip
        end

        workspace.enrichment.put(ip, saved)
        result.enriched_at = Time.now.utc.strftime("%Y-%m-%d %H:%M:%S")
      end

      # Opt-in live enrichment for domains & URLs (DNS records, Domain RDAP, TLS cert).
      def enrich_live_ioc(parsed, result, refresh: false)
        return unless %i[domain url].include?(parsed[:ioc_type])

        host = begin
          Services::UrlResolver.extract_host(result.target)
        rescue InvalidIndicator
          nil
        end
        return unless host

        http = Services::HttpClient.new(timeout: config.timeout, user_agent: config.user_agent)
        enrich_host_extras(host, result.target, http, result, refresh: refresh)
        result.enriched_at = Time.now.utc.strftime("%Y-%m-%d %H:%M:%S")
      end

      def enrich_host_extras(host, cache_key, http, result, refresh: false)
        if defined?(Services::DnsRecordClient) && (refresh || !result.live_extras.key?("dns_records"))
          begin
            records = Services::DnsRecordClient.new.lookup(host)
            unless records.empty?
              result.live_extras["dns_records"] = records
              workspace.enrichment.put_extra(cache_key, "dns_records", records)
            end
          rescue StandardError => e
            result.add_warning("DNS records: #{e.message}")
          end
        end

        if defined?(Services::DomainRdapClient) && (refresh || !result.live_extras.key?("domain_rdap"))
          begin
            rdap = Services::DomainRdapClient.new(http: http).lookup(host)
            if rdap
              result.live_extras["domain_rdap"] = rdap
              workspace.enrichment.put_extra(cache_key, "domain_rdap", rdap)
            end
          rescue StandardError => e
            result.add_warning("Domain RDAP: #{e.message}")
          end
        end

        if defined?(Services::TlsInspector) && (refresh || !result.live_extras.key?("tls"))
          begin
            tls = Services::TlsInspector.new(timeout: [config.timeout, 5].min).inspect_host(host)
            if tls
              result.live_extras["tls"] = tls
              workspace.enrichment.put_extra(cache_key, "tls", tls)
            end
          rescue StandardError => e
            result.add_warning("TLS: #{e.message}")
          end
        end
      end

      def score(result)
        if result.allowlisted?
          reason = result.allowlisted["reason"]
          label = reason && !reason.empty? ? "#{result.allowlisted['value']} — #{reason}" : result.allowlisted["value"]
          result.score = 0
          result.verdict = Models::Verdict.clean
          result.reasons = ["allowlisted (#{label}) — score suppressed (#{result.findings.size} raw feed hit(s))"]
          return
        end

        if result.private?
          result.score = 0
          result.verdict = Models::Verdict.unknown
          result.reasons = ["private/reserved address — external feeds do not apply"]
          return
        end

        outcome = scorer.score(result.findings)
        result.score = outcome[:score]
        result.verdict = outcome[:verdict]
        result.reasons = outcome[:reasons].dup

        if result.benign_context
          ctx = result.benign_context
          result.reasons << "benign context: #{ctx[:provider]} (#{ctx[:note]})"
        end
      end

      def attack_mapper
        @attack_mapper ||= AttackMapper.new(attack_repo: workspace.attack)
      end

      def warn_if_cache_empty(result)
        return if workspace.db.any_row?("indicators") || workspace.db.any_row?("iocs")

        result.add_warning("indicator cache is empty — run `spectre sync` first")
      end

      def warn_if_feeds_stale(result)
        return unless workspace.db.any_row?("feeds")

        newest = workspace.db.scalar("SELECT MAX(last_sync_at) FROM feeds WHERE last_status = 'ok'")
        return if newest.nil? || newest.to_s.empty?

        synced_at = Time.parse("#{newest} UTC")
        age_days = ((Time.now.utc - synced_at) / 86_400.0).floor
        return if age_days < STALE_DAYS

        result.add_warning("cached feeds are #{age_days} day(s) old — consider running `spectre sync`")
      rescue ArgumentError
        nil
      end

      def record_triage_history(result)
        workspace.history.record(
          ioc_type: result.ioc_type,
          value: result.target,
          verdict: result.verdict,
          score: result.score,
          hits_count: result.findings.size,
          feeds: result.feeds,
          mode: result.mode
        )
      rescue StandardError
        nil
      end

      def monotonic_ms
        Process.clock_gettime(Process::CLOCK_MONOTONIC) * 1000
      end
    end
  end
end
