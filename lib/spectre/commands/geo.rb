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
        lines = [
          theme.paint("Geolocation is disk-only: no query ever leaves this machine.", :muted),
          :divider
        ]

        missing_any = false
        TYPES.each do |type, path_for|
          path = path_for.call(config)
          label = theme.paint(ui.pad_right(type.upcase, 5), :bold_white)
          if File.file?(path)
            badge = ui.status_badge("OK", :ok)
            size = theme.paint("(#{ui.format_bytes(File.size(path))})", :muted)
            lines << "#{label} #{badge}  #{path} #{size}"
          else
            missing_any = true
            badge = ui.status_badge("MISSING", :warn)
            lines << "#{label} #{badge}  #{theme.paint(path, :muted)}"
          end
        end

        say("")
        say(ui.panel(lines,
                     title: theme.paint("OFFLINE GEOLOCATION (.mmdb)", :brand),
                     right_title: ui.mode_badge(:offline),
                     border_style: missing_any ? :yellow : :green))
        say("")
        if missing_any
          say(ui.hint("Download free mirrors: `spectre geo download --type city` and `spectre geo download --type asn`"))
          say(ui.hint("Or import existing MaxMind files: `spectre geo import <file.mmdb> --type city`"))
          say("")
        end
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
        say("  #{ui.status_badge('imported', :ok)} #{file} -> #{target}")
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
        say("  #{theme.paint(theme.glyph(:bullet), :accent)} Fetching #{theme.paint(source_url, :muted)}")
        http = Services::HttpClient.new(timeout: [config.timeout, 60].max, user_agent: config.user_agent)
        response = http.get(source_url)
        error!("empty response from #{source_url}") if response.body.empty?

        payload = gunzip_if_needed(response.body)
        FileUtils.mkdir_p(File.dirname(target))
        File.binwrite(target, payload)
        say("  #{ui.status_badge('wrote', :ok)} #{target} #{theme.paint("(#{ui.format_bytes(payload.bytesize)})", :muted)}")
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

      def verify(type, _path)
        geo = Services::GeoIp.new(city_path: config.geo_city_path, asn_path: config.geo_asn_path)
        probe = type == "city" ? geo.send(:city_db) : geo.send(:asn_db)
        result = probe.lookup("8.8.8.8")
        if result.found?
          say("  #{ui.status_badge('verified', :ok)} database readable")
        else
          say("  #{ui.status_badge('warning', :warn)} database readable but 8.8.8.8 not found")
        end
        0
      rescue Services::GeoIp::MissingDatabase => e
        error!(e.message)
      end
    end
  end
end
