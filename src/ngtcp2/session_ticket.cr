module Ngtcp2
  # What a client remembers to resume a TLS session, and to send early data
  # (0-RTT) while doing so. Passed to `Callbacks#on_session_ticket`, usually
  # several times per connection, and given to `Connection.client`.
  #
  # A ticket should be used once (RFC 8446 appendix C.4). It holds the keys of
  # the session, so store `#to_slice` confidentially.
  class SessionTicket
    private MAGIC = 0x4e475432_u32 # "NGT2"

    # The name the server was verified against, or that verification was skipped
    # for. A ticket can only be used with the same name.
    getter server_name : String?
    getter alpn : String
    # The QUIC version of the connection. A ticket can only be used with it.
    getter version : UInt32
    # Whether OpenSSL verified the server's certificate and name. If so, the ticket
    # can only be used with the same authorities and settings of verification. A
    # verifier does not count; it is called again when the ticket is used.
    getter? verified : Bool
    # Whether the server accepts early data.
    getter? early_data : Bool

    # :nodoc:
    getter session : Bytes
    # :nodoc:
    getter transport_params : Bytes
    # :nodoc:
    #
    # See `ClientTLS#trust`.
    getter trust : Bytes

    # :nodoc:
    def initialize(@server_name, @alpn, @version, @verified, @early_data, @transport_params, @session, @trust = Bytes.empty)
    end

    # Restores a ticket from `#to_slice`. Raises `ArgumentError` if *bytes* are
    # not from there.
    def self.new(bytes : Bytes) : self
      io = IO::Memory.new(bytes)
      raise ArgumentError.new("Not a session ticket") unless read(io, UInt32) == MAGIC
      flags = read(io, UInt8)
      version = read(io, UInt32)
      server_name, alpn = String.new(read_bytes(io)), String.new(read_bytes(io))
      transport_params, session, trust = read_bytes(io), read_bytes(io), read_bytes(io)
      raise ArgumentError.new("Trailing data in session ticket") unless io.pos == bytes.size
      new(server_name.presence, alpn, version, flags.bit(0) == 1, flags.bit(1) == 1, transport_params, session, trust)
    rescue IO::EOFError
      raise ArgumentError.new("Truncated session ticket")
    end

    private def self.read(io : IO, type : T.class) : T forall T
      io.read_bytes(type, IO::ByteFormat::BigEndian)
    end

    private def self.read_bytes(io : IO::Memory) : Bytes
      size = read(io, UInt32)
      raise IO::EOFError.new if size > io.size - io.pos
      bytes = Bytes.new(size)
      io.read_fully(bytes)
      bytes
    end

    # Serializes the ticket.
    def to_slice : Bytes
      io = IO::Memory.new
      io.write_bytes(MAGIC, IO::ByteFormat::BigEndian)
      io.write_byte((@verified ? 1_u8 : 0_u8) | (@early_data ? 2_u8 : 0_u8))
      io.write_bytes(@version, IO::ByteFormat::BigEndian)
      {(@server_name || "").to_slice, @alpn.to_slice, @transport_params, @session, @trust}.each do |bytes|
        io.write_bytes(bytes.size.to_u32, IO::ByteFormat::BigEndian)
        io.write(bytes)
      end
      io.to_slice
    end

    # Does not reveal any keys.
    def inspect(io : IO) : Nil
      io << "#<Ngtcp2::SessionTicket server_name=" << @server_name.inspect << " alpn=" << @alpn.inspect
      io << " early_data=" << @early_data << '>'
    end
  end
end
