# frozen_string_literal: true

module Spectre
  module Sources
    # Bert-JanP Open-Source Threat Intel Feeds — master directory of OSINT feeds (CSV).
    # Format: Vendor;Description;Category;Url;FeedStatus
    class BertJanpFeeds < Base
      source key: "bertjanp_feeds",
             name: "Bert-JanP Open-Source Threat Intel Feeds",
             url: "https://raw.githubusercontent.com/Bert-JanP/Open-Source-Threat-Intel-Feeds/main/ThreatIntelFeeds.csv",
             kind: :catalog,
             category: :catalog,
             weight: 0,
             group: "Master Feed Directories",
             format: :csv,
             ioc_types: %i[feed_catalog],
             frequency: "Daily"

      def parse(body)
        found = []
        csv_rows(body, col_sep: ";") do |row|
          next if row.size < 4

          vendor   = row[0]
          desc     = row[1]
          cat      = row[2]
          feed_url = row[3]
          status   = row[4].to_s

          next if vendor.downcase == "vendor" && feed_url.downcase == "url"
          next unless valid_url?(feed_url)

          meta = [cat, status].reject(&:empty?).join("/")
          prefix = meta.empty? ? vendor : "#{vendor} [#{meta}]"
          note = [prefix, desc].reject(&:empty?).join(" - ")

          found << entry(feed_url, type: :feed_catalog, note: note)
        end
        found
      end
    end

    # kraloveckey Threat Intelligence Feeds — curated directory of threat intel feeds (CSV).
    # Format: Vendor;Description;Category;Url;FeedStatus
    class KraloveckeyFeeds < BertJanpFeeds
      source key: "kraloveckey_feeds",
             name: "kraloveckey Threat Intelligence Feeds",
             url: "https://raw.githubusercontent.com/kraloveckey/threat-intelligence-feeds/main/threat-intelligence-feeds.csv",
             kind: :catalog,
             category: :catalog,
             weight: 0,
             group: "Master Feed Directories",
             format: :csv,
             ioc_types: %i[feed_catalog],
             frequency: "Daily"
    end
  end
end
