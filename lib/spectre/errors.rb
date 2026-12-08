# frozen_string_literal: true

module Spectre
  # Base class for every error raised by Spectre. Catching this class is always
  # enough to know that Spectre itself failed (as opposed to a Ruby bug).
  class Error < StandardError; end

  # Raised when a command is used incorrectly (bad flag, unknown source, ...).
  class UsageError < Error; end

  # Raised when an indicator (IP / CIDR) cannot be parsed.
  class InvalidIndicator < Error; end

  # Raised when the local cache is missing or unusable.
  class StoreError < Error; end

  # Raised when the store is empty and the operation needs local data.
  class StoreEmpty < StoreError; end

  # Raised when a remote data source fails (HTTP error, truncated body, ...).
  class SourceError < Error; end

  # Raised when a network operation is attempted while running offline.
  # This is the guard that keeps the offline-first contract honest.
  class OfflineError < Error; end

  # Raised when a live enrichment (RDAP / DNS) fails. Live failures never abort
  # a triage: they are downgraded into warnings on the report.
  class EnrichmentError < Error; end

  # Raised when a URL or hostname cannot be resolved to an IP address.
  class ResolutionError < Error; end
end
