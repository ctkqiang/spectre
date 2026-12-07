# frozen_string_literal: true

module Spectre
  module Models
    # Geolocation + ASN facts for an IP. Populated from the local .mmdb files
    # (offline) and optionally enriched by live RDAP / Team Cymru lookups.
    class GeoRecord
      attr_accessor :country_code, :country_name, :city, :latitude, :longitude,
                    :timezone, :asn, :asn_organization, :network, :rdap_handle,
                    :rdap_created, :rdap_updated, :ptr, :rdap_country,
                    :sources

      def initialize(**attrs)
        @country_code = @country_name = @city = nil
        @latitude = @longitude = @timezone = nil
        @asn = @asn_organization = @network = nil
        @rdap_handle = @rdap_created = @rdap_updated = @ptr = @rdap_country = nil
        @sources = []
        attrs.each { |k, v| public_send("#{k}=", v) }
      end

      def country
        country_code || rdap_country
      end

      def to_h
        {
          country_code: country_code,
          country_name: country_name,
          city: city,
          latitude: latitude,
          longitude: longitude,
          timezone: timezone,
          network: network,
          asn: asn,
          asn_organization: asn_organization,
          ptr: ptr,
          rdap_handle: rdap_handle,
          rdap_created: rdap_created,
          rdap_updated: rdap_updated,
          sources: sources
        }.compact
      end
    end
  end
end
