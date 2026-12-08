# frozen_string_literal: true

require "ipaddr"

module Spectre
  module Services
    # Offline benign / known-good context database for false-positive reduction.
    # Identifies major public DNS resolvers, cloud/CDN ranges, and well-known
    # benign internet scanners (Googlebot, Shodan, Censys) completely offline.
    class BenignContext
      RangeEntry = Struct.new(:network, :provider, :category, :note, keyword_init: true)

      KNOWN_IPS = {
        "1.1.1.1"              => { provider: "Cloudflare", category: "public_dns", note: "Cloudflare Public DNS (1.1.1.1)" },
        "1.0.0.1"              => { provider: "Cloudflare", category: "public_dns", note: "Cloudflare Public DNS (1.0.0.1)" },
        "8.8.8.8"              => { provider: "Google", category: "public_dns", note: "Google Public DNS (8.8.8.8)" },
        "8.8.4.4"              => { provider: "Google", category: "public_dns", note: "Google Public DNS (8.8.4.4)" },
        "9.9.9.9"              => { provider: "Quad9", category: "public_dns", note: "Quad9 Public DNS" },
        "149.112.112.112"      => { provider: "Quad9", category: "public_dns", note: "Quad9 Public DNS" },
        "208.67.222.222"       => { provider: "Cisco OpenDNS", category: "public_dns", note: "OpenDNS Resolver" },
        "208.67.220.220"       => { provider: "Cisco OpenDNS", category: "public_dns", note: "OpenDNS Resolver" },
        "2001:4860:4860::8888" => { provider: "Google", category: "public_dns", note: "Google Public DNS IPv6" },
        "2001:4860:4860::8844" => { provider: "Google", category: "public_dns", note: "Google Public DNS IPv6" },
        "2606:4700:4700::1111" => { provider: "Cloudflare", category: "public_dns", note: "Cloudflare Public DNS IPv6" },
        "71.6.135.131"         => { provider: "Shodan", category: "benign_scanner", note: "Shodan research scanner" },
        "71.6.146.185"         => { provider: "Shodan", category: "benign_scanner", note: "Shodan research scanner" },
        "71.6.158.166"         => { provider: "Shodan", category: "benign_scanner", note: "Shodan research scanner" },
        "71.6.165.200"         => { provider: "Shodan", category: "benign_scanner", note: "Shodan research scanner" },
        "71.6.167.142"         => { provider: "Shodan", category: "benign_scanner", note: "Shodan research scanner" },
        "66.240.236.119"       => { provider: "Shodan", category: "benign_scanner", note: "Shodan research scanner" },
        "198.20.69.74"         => { provider: "Shodan", category: "benign_scanner", note: "Shodan research scanner" },
        "198.20.70.114"        => { provider: "Shodan", category: "benign_scanner", note: "Shodan research scanner" }
      }.freeze

      KNOWN_CIDRS = [
        # Cloudflare CDN
        ["104.16.0.0/13",    "Cloudflare", "cdn", "Cloudflare CDN edge network"],
        ["104.24.0.0/14",    "Cloudflare", "cdn", "Cloudflare CDN edge network"],
        ["172.64.0.0/13",    "Cloudflare", "cdn", "Cloudflare CDN edge network"],
        ["173.245.48.0/20",  "Cloudflare", "cdn", "Cloudflare CDN edge network"],
        ["103.21.244.0/22",  "Cloudflare", "cdn", "Cloudflare CDN edge network"],
        ["103.22.200.0/22",  "Cloudflare", "cdn", "Cloudflare CDN edge network"],
        ["103.31.4.0/22",    "Cloudflare", "cdn", "Cloudflare CDN edge network"],
        ["141.101.64.0/18",  "Cloudflare", "cdn", "Cloudflare CDN edge network"],
        ["108.162.192.0/18", "Cloudflare", "cdn", "Cloudflare CDN edge network"],
        ["190.93.240.0/20",  "Cloudflare", "cdn", "Cloudflare CDN edge network"],
        ["188.114.96.0/20",  "Cloudflare", "cdn", "Cloudflare CDN edge network"],
        ["197.234.240.0/22", "Cloudflare", "cdn", "Cloudflare CDN edge network"],
        ["198.41.128.0/17",  "Cloudflare", "cdn", "Cloudflare CDN edge network"],
        ["162.158.0.0/15",   "Cloudflare", "cdn", "Cloudflare CDN edge network"],
        ["131.0.72.0/22",    "Cloudflare", "cdn", "Cloudflare CDN edge network"],
        ["2606:4700::/32",   "Cloudflare", "cdn", "Cloudflare CDN IPv6 network"],
        # Fastly CDN
        ["151.101.0.0/16",   "Fastly",     "cdn", "Fastly CDN edge network"],
        ["199.232.0.0/16",   "Fastly",     "cdn", "Fastly CDN edge network"],
        # Googlebot & Google Cloud
        ["66.249.64.0/19",   "Googlebot",  "benign_crawler", "Googlebot web crawler range"],
        ["34.0.0.0/9",       "GCP",        "cloud", "Google Cloud Platform range (shared hosting)"],
        ["35.184.0.0/13",    "GCP",        "cloud", "Google Cloud Platform range (shared hosting)"],
        # AWS CloudFront / Cloud
        ["52.84.0.0/15",     "AWS CloudFront", "cdn", "AWS CloudFront edge network"],
        ["54.230.0.0/16",    "AWS CloudFront", "cdn", "AWS CloudFront edge network"],
        ["13.32.0.0/15",     "AWS CloudFront", "cdn", "AWS CloudFront edge network"],
        ["13.224.0.0/14",    "AWS CloudFront", "cdn", "AWS CloudFront edge network"],
        # Azure Cloud
        ["13.64.0.0/11",     "Microsoft Azure", "cloud", "Microsoft Azure range (shared hosting)"],
        ["20.0.0.0/11",      "Microsoft Azure", "cloud", "Microsoft Azure range (shared hosting)"],
        ["40.64.0.0/10",     "Microsoft Azure", "cloud", "Microsoft Azure range (shared hosting)"],
        # Censys scanners
        ["162.142.125.0/24", "Censys",     "benign_scanner", "Censys internet research scanner"],
        ["167.94.138.0/24",  "Censys",     "benign_scanner", "Censys internet research scanner"],
        ["167.94.145.0/24",  "Censys",     "benign_scanner", "Censys internet research scanner"],
        ["167.94.146.0/24",  "Censys",     "benign_scanner", "Censys internet research scanner"],
        ["167.248.133.0/24", "Censys",     "benign_scanner", "Censys internet research scanner"],
        ["199.45.154.0/24",  "Censys",     "benign_scanner", "Censys internet research scanner"],
        ["199.45.155.0/24",  "Censys",     "benign_scanner", "Censys internet research scanner"]
      ].map { |cidr, prov, cat, note| RangeEntry.new(network: IPAddr.new(cidr), provider: prov, category: cat, note: note) }.freeze

      KNOWN_DOMAINS = {
        "google.com"       => { provider: "Google", category: "major_platform", note: "Major trusted platform domain" },
        "googleapis.com"   => { provider: "Google", category: "cloud_api", note: "Google Cloud API domain" },
        "cloudflare.com"   => { provider: "Cloudflare", category: "cdn", note: "Cloudflare infrastructure domain" },
        "github.com"       => { provider: "GitHub", category: "major_platform", note: "GitHub platform domain" },
        "microsoft.com"    => { provider: "Microsoft", category: "major_platform", note: "Microsoft platform domain" },
        "apple.com"        => { provider: "Apple", category: "major_platform", note: "Apple platform domain" },
        "amazonaws.com"    => { provider: "AWS", category: "cloud", note: "AWS shared infrastructure domain" },
        "cloudfront.net"   => { provider: "AWS CloudFront", category: "cdn", note: "AWS CloudFront CDN domain (shared)" },
        "azurewebsites.net" => { provider: "Microsoft Azure", category: "cloud", note: "Azure App Service domain (shared)" },
        "fastly.net"       => { provider: "Fastly", category: "cdn", note: "Fastly CDN domain" },
        "akamaiedge.net"   => { provider: "Akamai", category: "cdn", note: "Akamai CDN domain" }
      }.freeze

      def lookup_ip(ip_str)
        str = ip_str.to_s.strip
        exact = KNOWN_IPS[str]
        return exact.dup if exact

        target = IPAddr.new(str)
        hit = KNOWN_CIDRS.find { |r| r.network.ipv4? == target.ipv4? && r.network.include?(target) }
        return nil unless hit

        { provider: hit.provider, category: hit.category, note: hit.note, cidr: "#{hit.network}/#{hit.network.prefix}" }
      rescue IPAddr::InvalidAddressError, ArgumentError
        nil
      end

      def lookup_domain(domain_str)
        host = domain_str.to_s.strip.downcase.chomp(".")
        return nil if host.empty?

        labels = host.split(".")
        (0..[labels.size - 2, 0].max).each do |idx|
          cand = labels[idx..].join(".")
          return KNOWN_DOMAINS[cand].dup if KNOWN_DOMAINS.key?(cand)
        end
        nil
      end

      def lookup(value, type: nil)
        case type.to_s
        when "ip"
          lookup_ip(value)
        when "domain"
          lookup_domain(value)
        when "url"
          begin
            host = Services::UrlResolver.extract_host(value)
            lookup_ip(host) || lookup_domain(host)
          rescue InvalidIndicator
            nil
          end
        else
          lookup_ip(value) || lookup_domain(value)
        end
      end
    end
  end
end
