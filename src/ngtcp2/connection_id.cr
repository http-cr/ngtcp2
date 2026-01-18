module Ngtcp2
  # Crystal wrapper for ngtcp2_cid providing safe initialization and comparison
  #
  # This wrapper provides a Crystal-friendly interface to ngtcp2 Connection IDs (CIDs)
  # while maintaining seamless FFI integration via `to_unsafe`.
  class ConnectionID
    include Comparable(ConnectionID)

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

      bytes = Bytes.new(length) { Random::Secure.rand(256).to_u8 }
      new(bytes)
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

    # Returns the length of the CID in bytes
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
      Slice.new(@cid.data.to_unsafe, MAX_LENGTH)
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

    # Returns a copy of the CID bytes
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

    # Comparison operator for sorting and equality
    def <=>(other : ConnectionID) : Int32
      to_bytes <=> other.to_bytes
    end

    # Equality check using ngtcp2_cid_eq
    #
    # Uses the library's native comparison for correctness.
    def ==(other : ConnectionID) : Bool
      LibNgtcp2.ngtcp2_cid_eq(pointerof(@cid), other.to_unsafe) != 0
    end

    # Hash code for use in hashes and sets
    def hash(hasher)
      to_bytes.hash(hasher)
    end

    # Returns pointer for FFI integration
    #
    # This allows ConnectionID to be passed directly to ngtcp2 functions.
    def to_unsafe : Pointer(LibNgtcp2::CID)
      pointerof(@cid)
    end

    # String representation for debugging
    def inspect(io : IO) : Nil
      io << "ConnectionID(0x" << to_hex << ")"
    end

    def to_s(io : IO) : Nil
      io << "0x" << to_hex
    end
  end

  # Wrapper for connection ID with associated metadata
  #
  # This represents an active destination connection ID (DCID) with
  # its sequence number, associated path, and stateless reset token.
  class ActiveConnectionID
    getter sequence : UInt64
    getter cid : ConnectionID
    getter path : PathStorage
    getter token : Bytes?

    def initialize(@sequence : UInt64, @cid : ConnectionID, @path : PathStorage, @token : Bytes?)
    end

    # Create from LibNgtcp2::CidToken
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
