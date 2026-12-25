module Ngtcp2
  # Generates and verifies the tokens a server hands out, all from one secret.
  #
  # Servers that share a secret accept each other's tokens, and a restarted
  # server can still send stateless resets for the connections it forgot. The
  # secret must be random and kept confidential.
  #
  # ```
  # secret = Ngtcp2::TokenSecret.random
  # client = Socket::IPAddress.new("192.0.2.1", 5000)
  #
  # token = secret.address_token(client)
  # secret.verify_address_token(token, client, timeout: 1.day) # => Bytes[]
  # ```
  #
  # Instances are immutable and can be shared between threads.
  class TokenSecret
    # The smallest secret accepted, in bytes.
    MIN_SIZE = 16
    # The most data `#address_token` can carry, in bytes.
    MAX_DATA_SIZE = 256

    @secret : Bytes

    # Copies *secret*, at least 16 bytes.
    def initialize(secret : Bytes)
      raise ArgumentError.new("Secret too short: #{secret.size} bytes") if secret.size < MIN_SIZE
      @secret = secret.dup
    end

    # Generates an unpredictable secret.
    def self.random : self
      new(Random::Secure.random_bytes(32))
    end

    # Derives the stateless reset token for *connection_id*.
    def stateless_reset_token(connection_id : ConnectionID) : StatelessResetToken
      raise ArgumentError.new("A zero-length connection ID has no stateless reset token") if connection_id.empty?
      cid = connection_id.to_native
      token = uninitialized UInt8[16]
      status = LibNgtcp2Crypto.generate_stateless_reset_token(token, @secret, @secret.size, pointerof(cid))
      raise Error.new("Generating a stateless reset token failed") unless status == 0
      StatelessResetToken.new(token)
    end

    # Generates the token for a Retry packet. *scid* is the source connection ID
    # of the Retry packet, and *original_dcid* the destination connection ID of
    # the Initial packet it answers.
    def retry_token(version : UInt32, remote : Socket::IPAddress, scid : ConnectionID,
                    original_dcid : ConnectionID, *, now : Time = Time.utc) : Bytes
      token = Bytes.new(LibNgtcp2Crypto::MAX_RETRY_TOKENLEN2)
      scid_native, original = scid.to_native, original_dcid.to_native
      size = LibNgtcp2Crypto.generate_retry_token2(token, @secret, @secret.size, version,
        remote, remote.size, pointerof(scid_native), pointerof(original), timestamp(now))
      raise Error.new("Generating a Retry token failed") if size < 0
      token[0, size]
    end

    # Verifies the token of an Initial packet sent in response to a Retry packet.
    # *dcid* is the destination connection ID of the Initial packet.
    #
    # Returns the original destination connection ID, to be passed to
    # `Connection.server`, or nil if the token is not genuine, was made for
    # another address, or is older than *timeout*. Such a client must be refused
    # with `TransportErrorCode::InvalidToken`.
    def verify_retry_token(token : Bytes, version : UInt32, remote : Socket::IPAddress, dcid : ConnectionID,
                           *, timeout : Time::Span = 10.seconds, now : Time = Time.utc) : ConnectionID?
      return if token.empty?
      dcid_native = dcid.to_native
      status = LibNgtcp2Crypto.verify_retry_token2(out original, token, token.size, @secret, @secret.size, version,
        remote, remote.size, pointerof(dcid_native), Ngtcp2.nanoseconds(timeout), timestamp(now))
      ConnectionID.new(original) if verified?(status)
    end

    # Generates a token that proves the client's address in a later connection,
    # to be sent with `Connection#submit_new_token`. *data* is encrypted and
    # returned by `#verify_address_token`; there can be `MAX_DATA_SIZE` bytes of
    # it.
    def address_token(remote : Socket::IPAddress, data : Bytes = Bytes.empty, *, now : Time = Time.utc) : Bytes
      raise ArgumentError.new("Too much data: #{data.size} bytes") if data.size > MAX_DATA_SIZE
      token = Bytes.new(LibNgtcp2Crypto::MAX_REGULAR_TOKENLEN + data.size)
      size = LibNgtcp2Crypto.generate_regular_token2(token, @secret, @secret.size,
        remote, remote.size, data.to_unsafe.as(Void*), data.size, timestamp(now))
      raise Error.new("Generating an address token failed") if size < 0
      token[0, size]
    end

    # Verifies a token made by `#address_token`, regardless of the port. Returns
    # the data in it, or nil if the token is not genuine, was made for another
    # address, or is older than *timeout*. Such a token is to be ignored.
    def verify_address_token(token : Bytes, remote : Socket::IPAddress,
                             *, timeout : Time::Span, now : Time = Time.utc) : Bytes?
      return if token.empty?
      # The data is shorter than the token it is in, so it always fits.
      data = Bytes.new(token.size)
      size = LibNgtcp2Crypto.verify_regular_token2(data.to_unsafe.as(Void*), data.size, token, token.size,
        @secret, @secret.size, remote, remote.size, Ngtcp2.nanoseconds(timeout), timestamp(now))
      data[0, size] if verified?(size)
    end

    # Which kind of token *token* claims to be, judging by its first byte.
    def self.type_of(token : Bytes) : TokenType
      case token.first?
      when LibNgtcp2Crypto::TOKEN_MAGIC_RETRY2  then TokenType::Retry
      when LibNgtcp2Crypto::TOKEN_MAGIC_REGULAR then TokenType::NewToken
      else                                           TokenType::Unknown
      end
    end

    # Does not reveal the secret.
    def inspect(io : IO) : Nil
      io << "#<Ngtcp2::TokenSecret>"
    end

    private def verified?(status : Int) : Bool
      return true if status >= 0
      # Failing to verify leaves errors behind that would confuse other users
      # of OpenSSL on this thread.
      LibOpenSSLExt.err_clear_error
      case status
      when LibNgtcp2Crypto::ERR_UNREADABLE_TOKEN, LibNgtcp2Crypto::ERR_VERIFY_TOKEN
        false
      else
        raise Error.new("Verifying a token failed (#{status})")
      end
    end

    # Wall clock time, so that tokens outlive the process.
    private def timestamp(time : Time) : UInt64
      time.to_unix_ns.to_u64
    end
  end
end
