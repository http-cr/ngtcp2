module Ngtcp2
  private MONOTONIC_EPOCH = {% if Time.class.has_method?(:instant) %} Time.instant {% else %} Time.monotonic {% end %}

  # The current time of a monotonic clock in nanoseconds, in the form the
  # methods of `Connection` take. The origin is arbitrary and differs between
  # processes.
  def self.timestamp : UInt64
    now = {% if Time.class.has_method?(:instant) %} Time.instant {% else %} Time.monotonic {% end %}
    # Never zero, and never negative on a clock read concurrently with the epoch.
    1_000_000_000_u64 + Math.max(now - MONOTONIC_EPOCH, Time::Span.zero).total_nanoseconds.to_u64
  end

  # :nodoc:
  def self.span(nanoseconds : UInt64) : Time::Span
    Time::Span.new(
      seconds: (nanoseconds // 1_000_000_000).to_i64,
      nanoseconds: (nanoseconds % 1_000_000_000).to_i64)
  end

  # :nodoc:
  def self.nanoseconds(span : Time::Span) : UInt64
    raise ArgumentError.new("Negative duration: #{span}") if span.negative?
    raise ArgumentError.new("Duration too long: #{span}") if span.total_seconds > Int64::MAX // 1_000_000_000
    span.to_i.to_u64 * 1_000_000_000 + span.nanoseconds
  end

  # :nodoc:
  def self.varint(value : Int, name : String) : UInt64
    unless 0 <= value <= MAX_VARINT
      raise ArgumentError.new("#{name} out of range: #{value}")
    end
    value.to_u64
  end
end
