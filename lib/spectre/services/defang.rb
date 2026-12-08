# frozen_string_literal: true

module Spectre
  module Services
    # Safely defangs and refangs indicators (URLs, domains, IPs, emails)
    # so analysts can share reports without creating accidental clickable links.
    module Defang
      module_function

      # Turn active indicators into safe defanged text.
      def defang(text)
        s = text.to_s
        return s if s.empty?

        # Defang schemes first
        s = s.gsub(/\bhttp(s?):\/\//i) { "hxxp#{Regexp.last_match(1)}://" }
        s = s.gsub(/\bftp:\/\//i, "fxp://")
        # Defang IPv4 addresses
        s = s.gsub(/\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/, '\1[.]\2[.]\3[.]\4')
        # Defang email @
        s = s.gsub(/([a-z0-9._%+\-]+)@([a-z0-9.\-]+\.[a-z]{2,})/i) do
          "#{Regexp.last_match(1)}[@]#{Regexp.last_match(2).gsub('.', '[.]')}"
        end
        # Defang domain dots (avoiding already-defanged [.] and decimal numbers)
        s = s.gsub(/(?<=[a-z0-9\-])\.(?=[a-z]{2,}\b)/i, "[.]")
        s
      end

      # Restore defanged indicators back to canonical form.
      def refang(text)
        s = text.to_s
        return s if s.empty?

        s = s.gsub(/\bhxxp(s?):\/\//i) { "http#{Regexp.last_match(1)}://" }
        s = s.gsub(/\bfxp:\/\//i, "ftp://")
        s = s.gsub(/\[\.\]/, ".")
        s = s.gsub(/\(\.\)/, ".")
        s = s.gsub(/\{\.\}/, ".")
        s = s.gsub(/\[:\]/, ":")
        s = s.gsub(/\[@\]/, "@")
        s = s.gsub(/\[dot\]/i, ".")
        s
      end
    end
  end
end
