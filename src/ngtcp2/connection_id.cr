module Ngtcp2
  # Crystal wrapper for `ngtcp2_cid` providing safe initialization and comparison.
  #
  # This wrapper provides a Crystal-friendly interface to ngtcp2 Connection IDs (CIDs)
  # while maintaining seamless FFI integration via `to_unsafe`.
  #
  # ```
  # cid = Ngtcp2::ConnectionID.random(8)
  # puts cid.to_hex
  # ```
  class ConnectionID
    include Comparable(ConnectionID)

    # Maximum length of a QUIC v1 Connection ID in bytes (20 bytes per RFC 9000).
    MAX_LENGTH = 20

    @cid : LibNgtcp2::CID

    # Create a ConnectionID from raw bytes
    #
    # ```
    # cid = Ngtcp2::ConnectionID.new(Bytes[0x01, 0x02, 0x03, 0x04])
    # ```
    def initialize(bytes : Bytes)
      raise ArgumentError.new("CID too long (max #{MAX_LENGTH} bytes)") if bytes.size > MAX_LENGTH
      raise ArgumentError.new("CID cannot be empty") if bytes.empty?

      @cid = LibNgtcp2::CID.new
      LibNgtcp2.ngtcp2_cid_init(pointerof(@cid), bytes.to_unsafe, LibC::SizeT.new(bytes.size))
    end

    # Create a ConnectionID with a seed byte pattern
    #
    # Generates a CID by incrementing from the seed byte.
    # Useful for testing and generating deterministic CIDs.
    #
    # ```
    # cid = Ngtcp2::ConnectionID.generate(seed: 0x01_u8, length: 8)
    # # Creates CID with bytes [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]
    # ```
    def self.generate(seed : UInt8, length : Int32 = 8) : ConnectionID
      raise ArgumentError.new("Length must be 1-#{MAX_LENGTH}") unless (1..MAX_LENGTH).includes?(length)

      bytes = Bytes.new(length) { |i| (seed &+ i.to_u8) }
      new(bytes)
    end

    # Create a cryptographically random ConnectionID
    #
    # ```
    # cid = Ngtcp2::ConnectionID.random(length: 8)
    # ```
    def self.random(length : Int32 = 8) : ConnectionID
      raise ArgumentError.new("Length must be 1-#{MAX_LENGTH}") unless (1..MAX_LENGTH).includes?(length)

      new(Random::Secure.random_bytes(length))
    end

    # Create a ConnectionID from a raw CID pointer (for callbacks)
    #
    # This copies the CID value from the pointer into a new ConnectionID instance.
    # The pointer must point to a valid LibNgtcp2::CID struct.
    #
    # ```
    # # In a callback:
    # cid_wrapper = ConnectionID.from_pointer(raw_cid_ptr)
    # ```
    def self.from_pointer(ptr : Pointer(LibNgtcp2::CID)) : ConnectionID
      instance = allocate
      instance.initialize_from_pointer(ptr)
      instance
    end

    # Protected initializer for from_pointer - copies the CID value
    protected def initialize_from_pointer(ptr : Pointer(LibNgtcp2::CID))
      @cid = ptr.value
    end

    # Returns the length of the CID in bytes.
    #
    # ```
    # cid = Ngtcp2::ConnectionID.random(8)
    # cid.size # => 8
    # ```
    def size : Int32
      @cid.datalen.to_i
    end

    # Returns a slice view of the CID data (for callbacks to mutate)
    #
    # This provides direct access to the underlying CID data buffer,
    # allowing callbacks like get_new_connection_id to populate it.
    #
    # ```
    # cid.data[0] = 0xFF # Set first byte
    # ```
    def data : Slice(UInt8)
      Slice.new(pointerof(@cid.@data).as(UInt8*), MAX_LENGTH)
    end

    # Set the length of the CID (for callbacks)
    #
    # Used by callbacks that need to populate a CID with a specific length.
    #
    # ```
    # cid.datalen = 8 # Set CID length to 8 bytes
    # ```
    def datalen=(len : LibC::SizeT)
      @cid.datalen = len
    end

    # Returns a copy of the CID bytes.
    #
    # ```
    # cid = Ngtcp2::ConnectionID.new(Bytes[0x01, 0x02])
    # cid.to_bytes # => Bytes[1, 2]
    # ```
    def to_bytes : Bytes
      Bytes.new(size) { |i| @cid.data[i] }
    end

    # Returns hex representation of the CID
    #
    # ```
    # cid = Ngtcp2::ConnectionID.new(Bytes[0x01, 0x02, 0x0A, 0xFF])
    # cid.to_hex # => "01020AFF"
    # ```
    def to_hex : String
      to_bytes.hexstring.upcase
    end

    # Compares two connection IDs lexicographically by their byte representation.
    #
    # ```
    # a = Ngtcp2::ConnectionID.new(Bytes[0x01])
    # b = Ngtcp2::ConnectionID.new(Bytes[0x02])
    # (a <=> b) # => -1
    # ```
    def <=>(other : ConnectionID) : Int32
      to_bytes <=> other.to_bytes
    end

    # Checks equality with *other* using `ngtcp2_cid_eq`.
    #
    # ```
    # a = Ngtcp2::ConnectionID.new(Bytes[0x01, 0x02])
    # b = Ngtcp2::ConnectionID.new(Bytes[0x01, 0x02])
    # a == b # => true
    # ```
    def ==(other : ConnectionID) : Bool
      LibNgtcp2.ngtcp2_cid_eq(pointerof(@cid), other.to_unsafe) != 0
    end

    # Appends this CID's bytes to *hasher* so `ConnectionID` can be used as a `Hash` key.
    #
    # ```
    # map = {Ngtcp2::ConnectionID.random => "client-1"}
    # ```
    def hash(hasher)
      to_bytes.hash(hasher)
    end

    # Returns a pointer to the underlying `LibNgtcp2::CID` struct for FFI integration.
    #
    # This allows `ConnectionID` to be passed directly to ngtcp2 functions.
    #
    # ```
    # cid = Ngtcp2::ConnectionID.random
    # raw_ptr = cid.to_unsafe
    # ```
    def to_unsafe : Pointer(LibNgtcp2::CID)
      pointerof(@cid)
    end

    # Writes a debug representation such as `"ConnectionID(0x0102)"` to *io*.
    #
    # ```
    # cid = Ngtcp2::ConnectionID.new(Bytes[0x01, 0x02])
    # cid.inspect # => "ConnectionID(0x0102)"
    # ```
    def inspect(io : IO) : Nil
      io << "ConnectionID(0x" << to_hex << ")"
    end

    # Writes a hex string prefixed with `"0x"` to *io*.
    #
    # ```
    # cid = Ngtcp2::ConnectionID.new(Bytes[0x01, 0x02])
    # cid.to_s # => "0x0102"
    # ```
    def to_s(io : IO) : Nil
      io << "0x" << to_hex
    end
  end

  # Wrapper for a destination connection ID (DCID) with associated metadata.
  #
  # Represents an active DCID returned by `Connection#get_active_dcid`, including
  # its sequence number, associated network path, and optional stateless reset token.
  #
  # ```
  # connection.get_active_dcid.each do |active|
  #   puts "seq=#{active.sequence} cid=#{active.cid}"
  # end
  # ```
  class ActiveConnectionID
    # Sequence number assigned to this connection ID.
    #
    # ```
    # active.sequence # => 0_u64
    # ```
    getter sequence : UInt64

    # The connection ID value.
    #
    # ```
    # active.cid.to_hex
    # ```
    getter cid : ConnectionID

    # The network path associated with this connection ID.
    #
    # ```
    # active.path
    # ```
    getter path : PathStorage

    # Optional 16-byte stateless reset token associated with this connection ID.
    #
    # ```
    # if token = active.token
    #   puts "Reset token: #{token.hexstring}"
    # end
    # ```
    getter token : Bytes?

    # Creates a new `ActiveConnectionID` with its *sequence*, *cid*, *path*, and optional *token*.
    #
    # ```
    # active = Ngtcp2::ActiveConnectionID.new(0_u64, cid, path, nil)
    # ```
    def initialize(@sequence : UInt64, @cid : ConnectionID, @path : PathStorage, @token : Bytes?)
    end

    # Creates an `ActiveConnectionID` from a `LibNgtcp2::CidToken` struct.
    #
    # ```
    # active = Ngtcp2::ActiveConnectionID.from_cid_token(raw_cid_token)
    # ```
    def self.from_cid_token(cid_token : LibNgtcp2::CidToken) : ActiveConnectionID
      cid = ConnectionID.from_pointer(pointerof(cid_token.cid))
      path = PathStorage.new(cid_token.ps)

      token = if cid_token.token_present != 0
                Bytes.new(LibNgtcp2::NGTCP2_STATELESS_RESET_TOKENLEN) do |i|
                  cid_token.token[i]
                end
              else
                nil
              end

      new(cid_token.seq, cid, path, token)
    end
  end
end
