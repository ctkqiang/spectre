# frozen_string_literal: true

require "optparse"

module Spectre
  module Commands
    # `spectre geo` — manage the local MaxMind databases (offline geolocation).
    class Geo < Base
      TYPES = {
        "city" => ->(c) { c.geo_city_path },
        "asn"  => ->(c) { c.geo_asn_path }
      }.freeze

      def run(argv)
        action = argv.shift || "status"
        case action
        when "status"   then status
        when "import"   then import(argv)
        when "download" then download(argv)
        else
          error!("unknown geo action #{action.inspect} (status|import|download)")
        end
      end

      private

      def status
        say("")
        say("  #{rule('Geolocation (disk-only)')}")
        say("  #{painter.call('no query ever leaves this machine', :bright_black)}")
        say("")
        TYPES.each do |type, path_for|
          path = path_for.call(config)
          if File.file?(path)
            size = format("%.1f KiB", File.size(path) / 1024.0)
            say("    #{painter.call(UI::OK, :green)} #{type.to_s.ljust(5)} #{size.rjust(11)}  #{path}")
          else
            say("    #{painter.call(UI::FAIL, :red)} #{type.to_s.ljust(5)} #{"MISSING".rjust(11)}  #{path}")
          end
        end
        say("")
        say("    #{painter.call(UI::ARROW, :cyan)} obtain GeoLite2 from your MaxMind account or any")
        say("      mirror, then: spectre geo import <file.mmdb> --type city")
        0
      end

      def import(argv)
        type = "city"
        parser = OptionParser.new do |o|
          o.banner = "Usage: spectre geo import <file.mmdb> [--type city|asn]"
          o.on("--type TYPE", TYPES.keys, "city (default) or asn") { |v| type = v }
        end
        parser.parse!(argv)

        file = argv.shift
        error!("usage: spectre geo import <file.mmdb> [--type city|asn]") unless file
        error!("file not found: #{file}") unless File.file?(file)

        target = TYPES.fetch(type).call(config)
        FileUtils.mkdir_p(File.dirname(target))
        FileUtils.cp(file, target)
        say("  imported #{file} -> #{target}")
        verify(type, target)
        0
      end

      def download(argv)
        type = "city"
        url = nil
        parser = OptionParser.new do |o|
          o.banner = "Usage: spectre geo download [--type city|asn] [--url URL]"
          o.on("--type TYPE", TYPES.keys, "city (default) or asn") { |v| type = v }
          o.on("--url URL", "Override the mirror URL") { |v| url = v }
        end
        parser.parse!(argv)

        target = TYPES.fetch(type).call(config)
        source_url = url || (type == "city" ? config.geo_mirror : config.geo_asn_mirror)
        say("  fetching #{source_url}")
        http = Services::HttpClient.new(timeout: [config.timeout, 60].max, user_agent: config.user_agent)
        response = http.get(source_url)
        error!("empty response from #{source_url}") if response.body.empty?

        payload = gunzip_if_needed(response.body)
        FileUtils.mkdir_p(File.dirname(target))
        File.binwrite(target, payload)
        say("  wrote #{target} (#{format('%.1f', payload.bytesize / 1024.0)} KiB)")
        verify(type, target)
        0
      rescue Spectre::Error => e
        error!(e.message)
      end

      # Some mirrors (db-ip.com) hand out .gz archives; accept both.
      def gunzip_if_needed(body)
        return body unless body.getbyte(0) == 0x1f && body.getbyte(1) == 0x8b

        require "zlib"
        require "stringio"
        Zlib::GzipReader.new(StringIO.new(body)).read
      rescue Zlib::Error => e
        error!("cannot gunzip download: #{e.message}")
      end

      def verify(type, path)
        geo = Services::GeoIp.new(city_path: config.geo_city_path, asn_path: config.geo_asn_path)
        probe = type == "city" ? geo.send(:city_db) : geo.send(:asn_db)
        result = probe.lookup("8.8.8.8")
        say(result.found? ? "  verified: database readable" : "  warning: database readable but 8.8.8.8 not found")
        0
      rescue Services::GeoIp::MissingDatabase => e
        error!(e.message)
      end
    end
  end
end
