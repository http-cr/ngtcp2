module Ngtcp2
  # High-level wrapper for QUIC token generation and verification
  #
  # Tokens are used in QUIC for:
  # - Address validation (Retry tokens)
  # - 0-RTT resumption (NEW_TOKEN / Regular tokens)
  #
  # ## Usage
  #
  # ```
  # # Server-side: Generate a retry token for address validation
  # client_addr = Socket::IPAddress.new("127.0.0.1", 1234)
  # token = Ngtcp2::CryptoToken.generate_retry_token(
  #   secret: secret_bytes,
  #   version: Ngtcp2::Bindings::LibNgtcp2::NGTCP2_PROTO_VER_V1,
  #   remote_addr: client_addr,
  #   retry_scid: retry_source_cid,
  #   odcid: original_dcid,
  #   timestamp: Time.utc.to_unix_ns.to_u64
  # )
  #
  # # Client connects with retry token...
  #
  # # Server-side: Verify the retry token
  # odcid = Ngtcp2::CryptoToken.verify_retry_token(
  #   token: received_token,
  #   secret: secret_bytes,
  #   version: Ngtcp2::Bindings::LibNgtcp2::NGTCP2_PROTO_VER_V1,
  #   remote_addr: client_addr,
  #   dcid: destination_cid,
  #   timeout: 10_000_000_000_u64, # 10 seconds in nanoseconds
  #   timestamp: Time.utc.to_unix_ns.to_u64
  # )
  # ```
  module CryptoToken
    # Generates a Retry token (v1 format) for client address validation.
    #
    # Returns the generated token as `Bytes`. Raises `Ngtcp2::Error` on failure.
    #
    # ```
    # token = Ngtcp2::CryptoToken.generate_retry_token(
    #   secret: secret,
    #   version: 0x00000001_u32,
    #   remote_addr: client_addr,
    #   retry_scid: retry_scid,
    #   odcid: original_dcid,
    #   timestamp: Time.utc.to_unix_ns.to_u64
    # )
    # ```
    def self.generate_retry_token(
      secret : Bytes,
      version : UInt32,
      remote_addr : Socket::IPAddress,
      retry_scid : ConnectionID,
      odcid : ConnectionID,
      timestamp : UInt64,
    ) : Bytes
      token = Bytes.new(LibCryptoOssl::CRYPTO_MAX_RETRY_TOKENLEN)

      written = LibCryptoOssl.ngtcp2_crypto_generate_retry_token(
        token.to_unsafe,
        secret.to_unsafe,
        LibC::SizeT.new(secret.size),
        version,
        remote_addr.to_unsafe.as(LibC::Sockaddr*),
        remote_addr.size,
        retry_scid.to_unsafe,
        odcid.to_unsafe,
        timestamp
      )

      Ngtcp2.check_error(written.to_i32, "Failed to generate retry token") if written < 0
      token[0, written.to_i]
    end

    # Verifies a Retry token (v1 format) and returns the original Destination Connection ID.
    #
    # Raises `Ngtcp2::Error` if the token is invalid, tampered, or expired past *timeout* nanoseconds.
    #
    # ```
    # odcid = Ngtcp2::CryptoToken.verify_retry_token(
    #   token: token,
    #   secret: secret,
    #   version: 0x00000001_u32,
    #   remote_addr: client_addr,
    #   dcid: dcid,
    #   timeout: 10_000_000_000_u64,
    #   timestamp: Time.utc.to_unix_ns.to_u64
    # )
    # ```
    def self.verify_retry_token(
      token : Bytes,
      secret : Bytes,
      version : UInt32,
      remote_addr : Socket::IPAddress,
      dcid : ConnectionID,
      timeout : UInt64,
      timestamp : UInt64,
    ) : ConnectionID
      # Create a ConnectionID that C can write to
      odcid = ConnectionID.allocate
      odcid.initialize(Bytes[0x00]) # Initialize with dummy byte

      result = LibCryptoOssl.ngtcp2_crypto_verify_retry_token(
        odcid.to_unsafe,
        token.to_unsafe,
        LibC::SizeT.new(token.size),
        secret.to_unsafe,
        LibC::SizeT.new(secret.size),
        version,
        remote_addr.to_unsafe.as(LibC::Sockaddr*),
        remote_addr.size,
        dcid.to_unsafe,
        timeout,
        timestamp
      )

      Ngtcp2.check_error(result, "Failed to verify retry token") if result != 0
      odcid
    end

    # Generates a Retry token (v2 format, recommended for new deployments).
    #
    # Returns the generated token as `Bytes`. Raises `Ngtcp2::Error` on failure.
    #
    # ```
    # token = Ngtcp2::CryptoToken.generate_retry_token2(
    #   secret: secret,
    #   version: 0x00000001_u32,
    #   remote_addr: client_addr,
    #   retry_scid: retry_scid,
    #   odcid: original_dcid,
    #   timestamp: Time.utc.to_unix_ns.to_u64
    # )
    # ```
    def self.generate_retry_token2(
      secret : Bytes,
      version : UInt32,
      remote_addr : Socket::IPAddress,
      retry_scid : ConnectionID,
      odcid : ConnectionID,
      timestamp : UInt64,
    ) : Bytes
      token = Bytes.new(LibCryptoOssl::CRYPTO_MAX_RETRY_TOKENLEN2)

      written = LibCryptoOssl.ngtcp2_crypto_generate_retry_token2(
        token.to_unsafe,
        secret.to_unsafe,
        LibC::SizeT.new(secret.size),
        version,
        remote_addr.to_unsafe.as(LibC::Sockaddr*),
        remote_addr.size,
        retry_scid.to_unsafe,
        odcid.to_unsafe,
        timestamp
      )

      Ngtcp2.check_error(written.to_i32, "Failed to generate retry token v2") if written < 0
      token[0, written.to_i]
    end

    # Verifies a Retry token (v2 format) and returns the original Destination Connection ID.
    #
    # Raises `Ngtcp2::Error` if verification fails or the token has expired.
    #
    # ```
    # odcid = Ngtcp2::CryptoToken.verify_retry_token2(
    #   token: token,
    #   secret: secret,
    #   version: 0x00000001_u32,
    #   remote_addr: client_addr,
    #   dcid: dcid,
    #   timeout: 10_000_000_000_u64,
    #   timestamp: Time.utc.to_unix_ns.to_u64
    # )
    # ```
    def self.verify_retry_token2(
      token : Bytes,
      secret : Bytes,
      version : UInt32,
      remote_addr : Socket::IPAddress,
      dcid : ConnectionID,
      timeout : UInt64,
      timestamp : UInt64,
    ) : ConnectionID
      # Create a ConnectionID that C can write to
      odcid = ConnectionID.allocate
      odcid.initialize(Bytes[0x00]) # Initialize with dummy byte

      result = LibCryptoOssl.ngtcp2_crypto_verify_retry_token2(
        odcid.to_unsafe,
        token.to_unsafe,
        LibC::SizeT.new(token.size),
        secret.to_unsafe,
        LibC::SizeT.new(secret.size),
        version,
        remote_addr.to_unsafe.as(LibC::Sockaddr*),
        remote_addr.size,
        dcid.to_unsafe,
        timeout,
        timestamp
      )

      Ngtcp2.check_error(result, "Failed to verify retry token v2") if result != 0
      odcid
    end

    # Generates a Regular token (v1 format) for `NEW_TOKEN` frames and 0-RTT resumption.
    #
    # Returns the generated token as `Bytes`. Raises `Ngtcp2::Error` on failure.
    #
    # ```
    # token = Ngtcp2::CryptoToken.generate_regular_token(
    #   secret: secret,
    #   remote_addr: client_addr,
    #   timestamp: Time.utc.to_unix_ns.to_u64
    # )
    # ```
    def self.generate_regular_token(
      secret : Bytes,
      remote_addr : Socket::IPAddress,
      timestamp : UInt64,
    ) : Bytes
      token = Bytes.new(LibCryptoOssl::CRYPTO_MAX_REGULAR_TOKENLEN)

      written = LibCryptoOssl.ngtcp2_crypto_generate_regular_token(
        token.to_unsafe,
        secret.to_unsafe,
        LibC::SizeT.new(secret.size),
        remote_addr.to_unsafe.as(LibC::Sockaddr*),
        remote_addr.size,
        timestamp
      )

      Ngtcp2.check_error(written.to_i32, "Failed to generate regular token") if written < 0
      token[0, written.to_i]
    end

    # Verifies a Regular token (v1 format) received in a client Initial packet.
    #
    # Raises `Ngtcp2::Error` if verification fails or the token has expired.
    #
    # ```
    # Ngtcp2::CryptoToken.verify_regular_token(
    #   token: token,
    #   secret: secret,
    #   remote_addr: client_addr,
    #   timeout: 3_600_000_000_000_u64,
    #   timestamp: Time.utc.to_unix_ns.to_u64
    # )
    # ```
    def self.verify_regular_token(
      token : Bytes,
      secret : Bytes,
      remote_addr : Socket::IPAddress,
      timeout : UInt64,
      timestamp : UInt64,
    ) : Nil
      result = LibCryptoOssl.ngtcp2_crypto_verify_regular_token(
        token.to_unsafe,
        LibC::SizeT.new(token.size),
        secret.to_unsafe,
        LibC::SizeT.new(secret.size),
        remote_addr.to_unsafe.as(LibC::Sockaddr*),
        remote_addr.size,
        timeout,
        timestamp
      )

      Ngtcp2.check_error(result, "Failed to verify regular token") if result != 0
    end

    # Generates a Regular token (v2 format) embedding arbitrary application *data*.
    #
    # Returns the generated token as `Bytes`. Raises `Ngtcp2::Error` on failure.
    #
    # ```
    # token = Ngtcp2::CryptoToken.generate_regular_token2(
    #   secret: secret,
    #   remote_addr: client_addr,
    #   data: "region=us-east".to_slice,
    #   timestamp: Time.utc.to_unix_ns.to_u64
    # )
    # ```
    def self.generate_regular_token2(
      secret : Bytes,
      remote_addr : Socket::IPAddress,
      data : Bytes,
      timestamp : UInt64,
    ) : Bytes
      token = Bytes.new(LibCryptoOssl::CRYPTO_MAX_REGULAR_TOKENLEN)

      written = LibCryptoOssl.ngtcp2_crypto_generate_regular_token2(
        token.to_unsafe,
        secret.to_unsafe,
        LibC::SizeT.new(secret.size),
        remote_addr.to_unsafe.as(LibC::Sockaddr*),
        remote_addr.size,
        data.to_unsafe.as(Void*),
        LibC::SizeT.new(data.size),
        timestamp
      )

      Ngtcp2.check_error(written.to_i32, "Failed to generate regular token v2") if written < 0
      token[0, written.to_i]
    end

    # Verifies a Regular token (v2 format) and returns the embedded application data.
    #
    # Raises `Ngtcp2::Error` if verification fails or the token has expired.
    #
    # ```
    # payload = Ngtcp2::CryptoToken.verify_regular_token2(
    #   token: token,
    #   secret: secret,
    #   remote_addr: client_addr,
    #   timeout: 3_600_000_000_000_u64,
    #   timestamp: Time.utc.to_unix_ns.to_u64
    # )
    # ```
    def self.verify_regular_token2(
      token : Bytes,
      secret : Bytes,
      remote_addr : Socket::IPAddress,
      timeout : UInt64,
      timestamp : UInt64,
      max_datalen : Int32 = 256,
    ) : Bytes
      data = Bytes.new(max_datalen)

      written = LibCryptoOssl.ngtcp2_crypto_verify_regular_token2(
        data.to_unsafe.as(Void*),
        LibC::SizeT.new(max_datalen),
        token.to_unsafe,
        LibC::SizeT.new(token.size),
        secret.to_unsafe,
        LibC::SizeT.new(secret.size),
        remote_addr.to_unsafe.as(LibC::Sockaddr*),
        remote_addr.size,
        timeout,
        timestamp
      )

      Ngtcp2.check_error(written.to_i32, "Failed to verify regular token v2") if written < 0
      data[0, written.to_i]
    end

    # Generate a stateless reset token
    #
    # Stateless reset tokens allow servers to close connections without
    # maintaining state. The token is cryptographically bound to a
    # connection ID and a secret.
    #
    # Returns a 16-byte token as Bytes.
    #
    # ```
    # secret = Random::Secure.random_bytes(32)
    # token = Ngtcp2::CryptoToken.generate_stateless_reset_token(
    #   secret: secret,
    #   cid: connection_id
    # )
    # # Store token for later use in stateless reset packets
    # ```
    def self.generate_stateless_reset_token(
      secret : Bytes,
      cid : ConnectionID,
    ) : Bytes
      token = Bytes.new(16) # NGTCP2_STATELESS_RESET_TOKENLEN = 16

      result = LibCryptoOssl.ngtcp2_crypto_generate_stateless_reset_token(
        token.to_unsafe,
        secret.to_unsafe,
        LibC::SizeT.new(secret.size),
        cid.to_unsafe
      )

      Ngtcp2.check_error(result, "Failed to generate stateless reset token") if result != 0
      token
    end
  end
end
