# frozen_string_literal: true

require "json"

module Spectre
  module Sources
    # OpenPhish Community Feed — active phishing URLs (TXT).
    class OpenPhish < Base
      source key: "openphish",
             name: "OpenPhish Community Feed",
             url: "https://openphish.com/feed.txt",
             kind: :url,
             category: :phishing,
             weight: 40,
             group: "Phishing & Malicious URLs",
             format: :txt,
             ioc_types: %i[url],
             frequency: "12 hours"

      def parse(body)
        parse_url_list(body, note: "openphish")
      end
    end

    # URL Abuse Malware URLs — reported malware distribution URLs (TXT).
    class UrlAbuseMalware < Base
      source key: "urlabuse_malware",
             name: "URL Abuse Malware URLs",
             url: "https://urlabuse.com/public/data/malware_url.txt",
             kind: :url,
             category: :malware,
             weight: 40,
             group: "Phishing & Malicious URLs",
             format: :txt,
             ioc_types: %i[url],
             frequency: "Daily"

      def parse(body)
        parse_url_list(body, note: "urlabuse malware")
      end
    end

    # URL Abuse Phishing URLs — reported phishing URLs (TXT).
    class UrlAbusePhishing < Base
      source key: "urlabuse_phishing",
             name: "URL Abuse Phishing URLs",
             url: "https://urlabuse.com/public/data/phishing_url.txt",
             kind: :url,
             category: :phishing,
             weight: 40,
             group: "Phishing & Malicious URLs",
             format: :txt,
             ioc_types: %i[url],
             frequency: "Daily"

      def parse(body)
        parse_url_list(body, note: "urlabuse phishing")
      end
    end

    # URL Abuse Full Feed — JSON records with URL, reporter, rtype, and target metadata.
    class UrlAbuseFull < Base
      source key: "urlabuse_full",
             name: "URL Abuse Full Feed",
             url: "https://urlabuse.com/public/data/data.json",
             kind: :multi,
             category: :phishing,
             weight: 40,
             group: "Phishing & Malicious URLs",
             format: :json,
             ioc_types: %i[url domain],
             frequency: "Daily"

      def parse(body)
        data = JSON.parse(body)
        records = case data
                  when Array then data
                  when Hash  then Array(data["data"] || data["urls"] || data["entries"])
                  else []
                  end

        found = []
        records.each do |rec|
          next unless rec.is_a?(Hash)

          raw_url = rec["url"].to_s.strip
          next unless valid_url?(raw_url)

          rtype  = rec["rtype"].to_s.strip
          target = rec["target"].to_s.strip
          note = if !rtype.empty? && !target.empty?
                   "#{rtype} (#{target})"
                 elsif !rtype.empty?
                   rtype
                 else
                   "urlabuse"
                 end

          found << entry(raw_url, type: :url, note: note)

          host = extract_host_from_url(raw_url)
          if host && valid_domain?(host)
            found << entry(host, type: :domain, note: note)
          elsif host && valid_ip?(host)
            found << entry(host, type: :ip, note: note)
          end
        end
        found
      rescue JSON::ParserError
        []
      end
    end
  end
end
