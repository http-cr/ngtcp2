require "crypto/subtle"

module Ngtcp2
  # The 16 byte secret that proves a stateless reset (RFC 9000 section 10.3)
  # genuine. `TokenSecret#stateless_reset_token` derives one from a connection
  # ID. Tokens are compared in constant time and never printed.
  struct StatelessResetToken
    SIZE = LibNgtcp2::STATELESS_RESET_TOKENLEN

    @data : StaticArray(UInt8, 16)

    # Copies *bytes*, which must be 16.
    def initialize(bytes : Bytes)
      raise ArgumentError.new("A stateless reset token has 16 bytes, not #{bytes.size}") unless bytes.size == SIZE
      @data = StaticArray(UInt8, 16).new { |index| bytes[index] }
    end

    # :nodoc:
    def initialize(@data : StaticArray(UInt8, 16))
    end

    # Generates an unpredictable token.
    def self.random : self
      data = uninitialized UInt8[16]
      Random::Secure.random_bytes(data.to_slice)
      new(data)
    end

    # Returns a copy of the bytes.
    def bytes : Bytes
      @data.to_slice.dup
    end

    def ==(other : self) : Bool
      theirs = other.to_static_array
      Crypto::Subtle.constant_time_compare(@data.to_slice, theirs.to_slice)
    end

    def_hash @data

    def inspect(io : IO) : Nil
      io << "Ngtcp2::StatelessResetToken(...)"
    end

    def to_s(io : IO) : Nil
      inspect(io)
    end

    # :nodoc:
    def to_static_array : StaticArray(UInt8, 16)
      @data
    end

    # :nodoc:
    def to_native : LibNgtcp2::ResetToken
      token = LibNgtcp2::ResetToken.new
      token.data = @data
      token
    end
  end
end
