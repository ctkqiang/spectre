# frozen_string_literal: true

require "digest"

module Spectre
  module Services
    # Pure-Ruby RFC822 / MIME email parser for offline phishing triage.
    # Extracts headers, Received hop IPs, SPF/DKIM/DMARC auth results,
    # body URLs/domains, and attachment cryptographic hashes (MD5/SHA1/SHA256).
    class EmailParser
      Attachment = Struct.new(:filename, :content_type, :size, :md5, :sha1, :sha256, keyword_init: true)

      ParsedEmail = Struct.new(
        :headers, :from, :reply_to, :return_path, :to, :subject, :date,
        :auth_results, :hop_ips, :sender_domains, :body_text, :urls, :domains,
        :attachments, :anomalies,
        keyword_init: true
      )

      def initialize(extractor: IocExtractor.new)
        @extractor = extractor
      end

      def parse(raw)
        normalized = raw.to_s.gsub("\r\n", "\n")
        header_block, body_block = normalized.split("\n\n", 2)
        headers = parse_headers(header_block.to_s)

        from        = first_header(headers, "from")
        reply_to    = first_header(headers, "reply-to")
        return_path = first_header(headers, "return-path")
        to          = first_header(headers, "to")
        subject     = first_header(headers, "subject")
        date        = first_header(headers, "date")

        received_headers = Array(headers["received"])
        hop_ips = extract_hop_ips(received_headers)
        auth_results = parse_auth_results(headers)

        body_texts = []
        attachments = []
        content_type = first_header(headers, "content-type") || "text/plain"
        transfer_enc = first_header(headers, "content-transfer-encoding")
        parse_mime_part(content_type, transfer_enc, body_block.to_s, body_texts, attachments)

        combined_body = body_texts.join("\n")
        extracted = @extractor.extract(combined_body)
        sender_domains = [from, reply_to, return_path].filter_map { |v| extract_email_domain(v) }.uniq

        anomalies = detect_anomalies(
          from: from, reply_to: reply_to, return_path: return_path,
          auth_results: auth_results
        )

        ParsedEmail.new(
          headers: headers,
          from: from,
          reply_to: reply_to,
          return_path: return_path,
          to: to,
          subject: subject,
          date: date,
          auth_results: auth_results,
          hop_ips: hop_ips,
          sender_domains: sender_domains,
          body_text: combined_body,
          urls: extracted[:urls],
          domains: (extracted[:domains] + sender_domains).uniq,
          attachments: attachments,
          anomalies: anomalies
        )
      end

      private

      def parse_headers(block)
        headers = Hash.new { |h, k| h[k] = [] }
        current_key = nil

        block.each_line do |line|
          line = line.chomp
          if line.match?(/\A[ \t]+/) && current_key
            headers[current_key][-1] = "#{headers[current_key][-1]} #{line.strip}"
          elsif line.include?(":")
            key, val = line.split(":", 2)
            current_key = key.strip.downcase
            headers[current_key] << val.to_s.strip
          end
        end

        headers
      end

      def first_header(headers, name)
        vals = headers[name.downcase]
        vals && !vals.empty? ? vals.first : nil
      end

      def extract_hop_ips(received_headers)
        @extractor.extract(received_headers.join("\n"), include_private: false)[:ips]
      end

      def parse_auth_results(headers)
        combined = (Array(headers["authentication-results"]) + Array(headers["received-spf"])).join(" ; ")
        {
          spf:   extract_auth_token(combined, "spf"),
          dkim:  extract_auth_token(combined, "dkim"),
          dmarc: extract_auth_token(combined, "dmarc")
        }.compact
      end

      def extract_auth_token(text, mechanism)
        m = text.match(/\b#{mechanism}\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror|bestguesspass)\b/i)
        return m[1].downcase if m

        if mechanism == "spf"
          m2 = text.match(/\A\s*(pass|fail|softfail|neutral|none)\b/i)
          return m2[1].downcase if m2
        end
        nil
      end

      def parse_mime_part(content_type, transfer_encoding, body, body_texts, attachments)
        ct = content_type.to_s
        if ct.downcase.include?("multipart/")
          boundary = ct[/boundary\s*=\s*"?([^";\s]+)"?/i, 1]
          if boundary
            parts = body.split("--#{boundary}")
            parts[1..].to_a.each do |part|
              break if part.start_with?("--")

              part_hdr_raw, part_body = part.lstrip.split("\n\n", 2)
              next unless part_body

              part_hdrs = parse_headers(part_hdr_raw.to_s)
              part_ct   = first_header(part_hdrs, "content-type") || "text/plain"
              part_enc  = first_header(part_hdrs, "content-transfer-encoding")
              part_disp = first_header(part_hdrs, "content-disposition").to_s

              filename = part_disp[/filename\s*=\s*"?([^";\r\n]+)"?/i, 1] ||
                         part_ct[/name\s*=\s*"?([^";\r\n]+)"?/i, 1]

              if filename || part_disp.downcase.include?("attachment")
                decoded = decode_body(part_body.sub(/\n\z/, ""), part_enc)
                attachments << Attachment.new(
                  filename: filename || "attachment.bin",
                  content_type: part_ct.split(";").first.to_s.strip,
                  size: decoded.bytesize,
                  md5: Digest::MD5.hexdigest(decoded),
                  sha1: Digest::SHA1.hexdigest(decoded),
                  sha256: Digest::SHA256.hexdigest(decoded)
                )
              else
                parse_mime_part(part_ct, part_enc, part_body, body_texts, attachments)
              end
            end
            return
          end
        end

        decoded = decode_body(body, transfer_encoding)
        # Strip HTML tags lightly while preserving href URLs
        if ct.downcase.include?("text/html")
          hrefs = decoded.scan(/href\s*=\s*["']([^"']+)["']/i).flatten
          plain = decoded.gsub(/<[^>]+>/, " ")
          body_texts << ([plain] + hrefs).join("\n")
        else
          body_texts << decoded
        end
      end

      def decode_body(body, encoding)
        case encoding.to_s.strip.downcase
        when "base64"
          body.unpack1("m")
        when "quoted-printable"
          body.gsub(/=\n/, "").unpack1("M")
        else
          body
        end
      rescue StandardError
        body
      end

      def extract_email_domain(header_val)
        return nil if header_val.nil? || header_val.empty?

        m = header_val.match(/[a-z0-9._%+\-]+@([a-z0-9.\-]+\.[a-z]{2,})/i)
        m ? m[1].downcase.chomp(".") : nil
      end

      def detect_anomalies(from:, reply_to:, return_path:, auth_results:)
        anomalies = []
        from_dom = extract_email_domain(from)
        reply_dom = extract_email_domain(reply_to)
        ret_dom = extract_email_domain(return_path)

        if from_dom && reply_dom && from_dom != reply_dom
          anomalies << "From domain (#{from_dom}) differs from Reply-To domain (#{reply_dom})"
        end
        if from_dom && ret_dom && from_dom != ret_dom
          anomalies << "From domain (#{from_dom}) differs from Return-Path domain (#{ret_dom})"
        end
        %i[spf dkim dmarc].each do |mech|
          status = auth_results[mech]
          if %w[fail softfail].include?(status)
            anomalies << "#{mech.upcase} authentication #{status}"
          end
        end
        anomalies
      end
    end
  end
end
