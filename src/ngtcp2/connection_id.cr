module Ngtcp2
  # A QUIC connection ID: 0 to 20 bytes. Equality and hashing are by content,
  # so connection IDs can be used as keys to route packets.
  #
  # ```
  # cid = Ngtcp2::ConnectionID.random(16)
  # cid.size                                   # => 16
  # Ngtcp2::ConnectionID.new(cid.bytes) == cid # => true
  # ```
  struct ConnectionID
    include Indexable(UInt8)

    MAX_SIZE = LibNgtcp2::MAX_CIDLEN

    # The connection ID of size zero.
    EMPTY = new(Bytes.empty)

    @data : StaticArray(UInt8, 20)
    @size : UInt8

    # Copies *bytes*. Raises `ArgumentError` if there are more than 20.
    def initialize(bytes : Bytes)
      raise ArgumentError.new("Connection ID too long: #{bytes.size} bytes") if bytes.size > MAX_SIZE
      @data = StaticArray(UInt8, 20).new(0_u8)
      @data.to_unsafe.copy_from(bytes.to_unsafe, bytes.size)
      @size = bytes.size.to_u8
    end

    # :nodoc:
    def self.new(cid : LibNgtcp2::CID) : self
      new(Bytes.new(cid.data.to_unsafe, cid.datalen))
    end

    # Generates an unpredictable connection ID of *size* bytes.
    def self.random(size : Int = 16) : self
      raise ArgumentError.new("Invalid connection ID size: #{size}") unless 0 <= size <= MAX_SIZE
      buffer = uninitialized UInt8[20]
      bytes = buffer.to_slice[0, size]
      Random::Secure.random_bytes(bytes)
      new(bytes)
    end

    def size : Int32
      @size.to_i32
    end

    def unsafe_fetch(index : Int) : UInt8
      @data.unsafe_fetch(index)
    end

    # Returns a copy of the bytes.
    def bytes : Bytes
      Bytes.new(size) { |index| unsafe_fetch(index) }
    end

    def_equals_and_hash @size, @data

    # Writes the bytes in hexadecimal.
    def to_s(io : IO) : Nil
      each(&.to_s(io, 16, precision: 2))
    end

    def inspect(io : IO) : Nil
      io << "Ngtcp2::ConnectionID(" << self << ')'
    end

    # :nodoc:
    def to_native : LibNgtcp2::CID
      cid = LibNgtcp2::CID.new
      cid.datalen = @size
      cid.data = @data
      cid
    end
  end
end
