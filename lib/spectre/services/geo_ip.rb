# frozen_string_literal: true

require "maxminddb"

module Spectre
  module Services
    # Local MaxMind .mmdb reader.
    #
    # The databases live under ./data/mmdb and are read from disk only — a
    # triage never downloads or phones home for geolocation.
    class GeoIp
      class MissingDatabase < Spectre::Error; end

      attr_reader :city_path, :asn_path

      def initialize(city_path:, asn_path:)
        @city_path = city_path
        @asn_path = asn_path
        @city_db = nil
        @asn_db = nil
      end

      def city?
        File.file?(city_path)
      end

      def asn?
        File.file?(asn_path)
      end

      def available?
        city? || asn?
      end

      # @param ip [String]
      # @param record [Spectre::Models::GeoRecord] filled in place
      # @return [Spectre::Models::GeoRecord]
      def lookup(ip, record = Models::GeoRecord.new)
        lookup_city(ip, record) if city?
        lookup_asn(ip, record) if asn?
        record
      rescue RuntimeError => e # maxminddb raises bare RuntimeError on corrupt files
        raise MissingDatabase, "cannot read .mmdb: #{e.message}"
      end

      def describe
        {
          city: city? ? city_path : nil,
          asn: asn? ? asn_path : nil
        }
      end

      private

      def lookup_city(ip, record)
        result = city_db.lookup(ip)
        return record unless result.found?

        record.country_code = result.country.iso_code
        record.country_name = result.country.name
        record.city = result.city.name
        record.latitude = result.location.latitude
        record.longitude = result.location.longitude
        record.timezone = result.location.time_zone
        record.network = result.network if record.network.nil?
        record.sources << "mmdb-city"
        record
      end

      def lookup_asn(ip, record)
        result = asn_db.lookup(ip)
        return record unless result.found?

        data = result.to_hash
        record.asn = data["autonomous_system_number"]
        record.asn_organization = data["autonomous_system_organization"]
        record.network ||= data["network"]
        record.sources << "mmdb-asn"
        record
      end

      def city_db
        @city_db ||= open_db(city_path)
      end

      def asn_db
        @asn_db ||= open_db(asn_path)
      end

      def open_db(path)
        raise MissingDatabase, "missing MaxMind database: #{path}" unless File.file?(path)

        MaxMindDB.new(path)
      end
    end
  end
end
