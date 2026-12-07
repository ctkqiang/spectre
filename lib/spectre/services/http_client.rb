# frozen_string_literal: true

require "net/http"
require "uri"

module Spectre
  module Services
    # Thin Net::HTTP wrapper used by `sync` and by live enrichment.
    #
    # Offline-first contract: an HttpClient built with offline: true refuses to
    # run, so a code path that must not leak queries cannot do so by accident.
    class HttpClient
      REDIRECT_LIMIT = 5

      Response = Struct.new(:body, :status, :etag, :last_modified, :not_modified,
                            keyword_init: true)

      attr_reader :timeout, :user_agent

      def initialize(timeout: Config::DEFAULT_TIMEOUT, user_agent: Config::DEFAULT_USER_AGENT, offline: false)
        @timeout = timeout
        @user_agent = user_agent
        @offline = offline
      end

      # @return [Spectre::Services::HttpClient::Response]
      def get(url, etag: nil, last_modified: nil, limit: REDIRECT_LIMIT)
        raise OfflineError, "network access blocked (offline mode)" if @offline
        raise SourceError, "too many redirects for #{url}" if limit.zero?

        uri = URI.parse(url)
        raise SourceError, "unsupported URL #{url.inspect}" unless uri.is_a?(URI::HTTP)

        request = Net::HTTP::Get.new(uri.request_uri)
        request["User-Agent"] = user_agent
        request["Accept"] = "*/*"
        request["If-None-Match"] = etag if etag
        request["If-Modified-Since"] = last_modified if last_modified

        response = begin
          perform(uri, request)
        rescue Timeout::Error, SystemCallError, SocketError, OpenSSL::SSL::SSLError => e
          raise SourceError, "request to #{uri.host} failed: #{e.class}: #{e.message}"
        end

        case response
        when Net::HTTPSuccess
          Response.new(
            body: response.body.to_s,
            status: response.code.to_i,
            etag: response["ETag"],
            last_modified: response["Last-Modified"],
            not_modified: false
          )
        when Net::HTTPNotModified
          Response.new(body: "", status: 304, etag: etag, last_modified: last_modified,
                              not_modified: true)
        when Net::HTTPRedirection
          location = response["Location"]
          raise SourceError, "redirect without location from #{url}" unless location

          get(URI.join(url, location).to_s, etag: etag, last_modified: last_modified,
                                             limit: limit - 1)
        else
          raise SourceError, "#{uri.host} responded #{response.code}"
        end
      end

      private

      def perform(uri, request)
        Net::HTTP.start(uri.host, uri.port,
                        use_ssl: uri.scheme == "https",
                        open_timeout: timeout,
                        read_timeout: timeout) do |http|
          http.request(request)
        end
      end
    end
  end
end
