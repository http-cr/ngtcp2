module Ngtcp2
  # Advanced crypto utilities for custom TLS integration and key management
  #
  # This module provides low-level cryptographic functions for applications
  # that need direct control over QUIC/TLS key derivation, encryption, and
  # packet generation. Most applications should use the automatic callbacks
  # instead (see `Crypto` module).
  #
  # ## Use Cases
  #
  # - **Custom TLS Integration**: When not using ngtcp2_crypto callbacks
  # - **Key Export**: Deriving application keys from QUIC/TLS secrets
  # - **Direct Encryption Control**: Manual cipher context management
  # - **Stateless Packet Generation**: Writing packets without connection state
  # - **TLS-Specific Error Handling**: Preserving TLS error codes
  #
  # ## Example: HKDF Key Derivation
  #
  # ```
  # # Derive application key from QUIC secret
  # secret = get_quic_secret()
  # salt = Bytes.new(32)
  # info = "application key".to_slice
  #
  # md = Ngtcp2::CryptoUtils.md_sha256
  # key = Ngtcp2::CryptoUtils.hkdf(md, secret, salt, info, 32)
  # ```
  module CryptoUtils
    # HKDF Extract: Derive a pseudorandom key from input keying material
    #
    # This implements the HKDF-Extract step from RFC 5869.
    #
    # ```
    # md = Ngtcp2::CryptoUtils.md_sha256
    # secret = Random::Secure.random_bytes(32)
    # salt = Random::Secure.random_bytes(32)
    # prk = Ngtcp2::CryptoUtils.hkdf_extract(md, secret, salt)
    # ```
    def self.hkdf_extract(
      md : Pointer(LibNgtcp2::CryptoMd),
      secret : Bytes,
      salt : Bytes,
    ) : Bytes
      # Output length is the hash length
      hashlen = LibCryptoOssl.ngtcp2_crypto_md_hashlen(md)
      dest = Bytes.new(hashlen)

      result = LibCryptoOssl.ngtcp2_crypto_hkdf_extract(
        dest.to_unsafe,
        md,
        secret.to_unsafe,
        LibC::SizeT.new(secret.size),
        salt.to_unsafe,
        LibC::SizeT.new(salt.size)
      )

      Ngtcp2.check_error(result, "HKDF extract failed") if result != 0
      dest
    end

    # HKDF Expand: Derive output keying material from a pseudorandom key
    #
    # This implements the HKDF-Expand step from RFC 5869.
    #
    # ```
    # md = Ngtcp2::CryptoUtils.md_sha256
    # prk = get_pseudorandom_key()
    # info = "application key".to_slice
    # key = Ngtcp2::CryptoUtils.hkdf_expand(md, prk, info, 32)
    # ```
    def self.hkdf_expand(
      md : Pointer(LibNgtcp2::CryptoMd),
      secret : Bytes,
      info : Bytes,
      destlen : Int32,
    ) : Bytes
      dest = Bytes.new(destlen)

      result = LibCryptoOssl.ngtcp2_crypto_hkdf_expand(
        dest.to_unsafe,
        LibC::SizeT.new(destlen),
        md,
        secret.to_unsafe,
        LibC::SizeT.new(secret.size),
        info.to_unsafe,
        LibC::SizeT.new(info.size)
      )

      Ngtcp2.check_error(result, "HKDF expand failed") if result != 0
      dest
    end

    # HKDF: Full HKDF key derivation (Extract + Expand)
    #
    # This combines HKDF-Extract and HKDF-Expand as specified in RFC 5869.
    #
    # ```
    # md = Ngtcp2::CryptoUtils.md_sha256
    # ikm = Random::Secure.random_bytes(32) # Input Keying Material
    # salt = Random::Secure.random_bytes(32)
    # info = "quic key".to_slice
    # key = Ngtcp2::CryptoUtils.hkdf(md, ikm, salt, info, 32)
    # ```
    def self.hkdf(
      md : Pointer(LibNgtcp2::CryptoMd),
      secret : Bytes,
      salt : Bytes,
      info : Bytes,
      destlen : Int32,
    ) : Bytes
      dest = Bytes.new(destlen)

      result = LibCryptoOssl.ngtcp2_crypto_hkdf(
        dest.to_unsafe,
        LibC::SizeT.new(destlen),
        md,
        secret.to_unsafe,
        LibC::SizeT.new(secret.size),
        salt.to_unsafe,
        LibC::SizeT.new(salt.size),
        info.to_unsafe,
        LibC::SizeT.new(info.size)
      )

      Ngtcp2.check_error(result, "HKDF failed") if result != 0
      dest
    end

    # Initialize a CryptoCtx from TLS native handle (for 1-RTT encryption)
    #
    # This extracts negotiated ciphers and digests from the TLS session
    # and initializes a crypto context for regular (1-RTT) encryption.
    #
    # ```
    # ctx = LibNgtcp2::CryptoCtx.new
    # Ngtcp2::CryptoUtils.ctx_tls(pointerof(ctx), ssl_handle)
    # ```
    def self.ctx_tls(ctx : Pointer(LibNgtcp2::CryptoCtx), tls_native_handle : Pointer(Void)) : Pointer(LibNgtcp2::CryptoCtx)
      LibCryptoOssl.ngtcp2_crypto_ctx_tls(ctx, tls_native_handle)
    end

    # Initialize a CryptoCtx from TLS native handle (for 0-RTT encryption)
    #
    # This extracts negotiated ciphers and digests from the TLS session
    # and initializes a crypto context for early (0-RTT) encryption.
    #
    # ```
    # ctx = LibNgtcp2::CryptoCtx.new
    # Ngtcp2::CryptoUtils.ctx_tls_early(pointerof(ctx), ssl_handle)
    # ```
    def self.ctx_tls_early(ctx : Pointer(LibNgtcp2::CryptoCtx), tls_native_handle : Pointer(Void)) : Pointer(LibNgtcp2::CryptoCtx)
      LibCryptoOssl.ngtcp2_crypto_ctx_tls_early(ctx, tls_native_handle)
    end

    # Initialize a CryptoMd from native hash/digest handle
    #
    # Wraps a TLS library's native digest object (e.g., EVP_MD for OpenSSL).
    #
    # ```
    # md = LibNgtcp2::CryptoMd.new
    # evp_md = get_evp_sha256()
    # Ngtcp2::CryptoUtils.md_init(pointerof(md), evp_md)
    # ```
    def self.md_init(md : Pointer(LibNgtcp2::CryptoMd), native_handle : Pointer(Void)) : Pointer(LibNgtcp2::CryptoMd)
      LibCryptoOssl.ngtcp2_crypto_md_init(md, native_handle)
    end

    # Get hash length for a message digest
    #
    # ```
    # md = get_sha256_md()
    # len = Ngtcp2::CryptoUtils.md_hashlen(md) # => 32
    # ```
    def self.md_hashlen(md : Pointer(LibNgtcp2::CryptoMd)) : Int32
      LibCryptoOssl.ngtcp2_crypto_md_hashlen(md).to_i32
    end

    # Get AEAD key length
    #
    # ```
    # aead = get_aead_aes128()
    # keylen = Ngtcp2::CryptoUtils.aead_keylen(aead) # => 16
    # ```
    def self.aead_keylen(aead : Pointer(LibNgtcp2::CryptoAead)) : Int32
      LibCryptoOssl.ngtcp2_crypto_aead_keylen(aead).to_i32
    end

    # Get AEAD nonce length
    #
    # ```
    # aead = get_aead_aes128()
    # noncelen = Ngtcp2::CryptoUtils.aead_noncelen(aead) # => 12
    # ```
    def self.aead_noncelen(aead : Pointer(LibNgtcp2::CryptoAead)) : Int32
      LibCryptoOssl.ngtcp2_crypto_aead_noncelen(aead).to_i32
    end

    # Get packet protection IV length
    #
    # ```
    # aead = get_aead_aes128()
    # ivlen = Ngtcp2::CryptoUtils.packet_protection_ivlen(aead) # => 12
    # ```
    def self.packet_protection_ivlen(aead : Pointer(LibNgtcp2::CryptoAead)) : Int32
      LibCryptoOssl.ngtcp2_crypto_packet_protection_ivlen(aead).to_i32
    end

    # Derives and installs RX (decryption) keys for the given encryption *level*.
    #
    # Returns a tuple `{rx_secret, rx_key, rx_iv, rx_hp_key}`. Use this for custom
    # TLS integrations that do not rely on the automatic OpenSSL callbacks.
    #
    # ```
    # rx_secret, rx_key, rx_iv, rx_hp_key = Ngtcp2::CryptoUtils.derive_and_install_rx_key(
    #   connection,
    #   traffic_secret,
    #   Ngtcp2::LibNgtcp2::EncryptionLevel::Application
    # )
    # ```
    def self.derive_and_install_rx_key(
      conn : Connection,
      secret : Bytes,
      level : LibNgtcp2::EncryptionLevel,
    ) : {Bytes, Bytes, Bytes, Bytes}
      # Allocate buffers for derived key material
      rx_secret = Bytes.new(64)
      rx_key = Bytes.new(64)
      rx_iv = Bytes.new(64)
      rx_hp_key = Bytes.new(64)

      result = LibCryptoOssl.ngtcp2_crypto_derive_and_install_rx_key(
        conn.to_unsafe,
        rx_secret.to_unsafe,
        rx_key.to_unsafe,
        rx_iv.to_unsafe,
        rx_hp_key.to_unsafe,
        level,
        secret.to_unsafe,
        LibC::SizeT.new(secret.size)
      )

      Ngtcp2.check_error(result, "Failed to derive and install RX key") if result != 0
      {rx_secret, rx_key, rx_iv, rx_hp_key}
    end

    # Derives and installs TX (encryption) keys for the given encryption *level*.
    #
    # Returns a tuple `{tx_secret, tx_key, tx_iv, tx_hp_key}`. Use this for custom
    # TLS integrations that do not rely on the automatic OpenSSL callbacks.
    #
    # ```
    # tx_secret, tx_key, tx_iv, tx_hp_key = Ngtcp2::CryptoUtils.derive_and_install_tx_key(
    #   connection,
    #   traffic_secret,
    #   Ngtcp2::LibNgtcp2::EncryptionLevel::Application
    # )
    # ```
    def self.derive_and_install_tx_key(
      conn : Connection,
      secret : Bytes,
      level : LibNgtcp2::EncryptionLevel,
    ) : {Bytes, Bytes, Bytes, Bytes}
      # Allocate buffers for derived key material
      tx_secret = Bytes.new(64)
      tx_key = Bytes.new(64)
      tx_iv = Bytes.new(64)
      tx_hp_key = Bytes.new(64)

      result = LibCryptoOssl.ngtcp2_crypto_derive_and_install_tx_key(
        conn.to_unsafe,
        tx_secret.to_unsafe,
        tx_key.to_unsafe,
        tx_iv.to_unsafe,
        tx_hp_key.to_unsafe,
        level,
        secret.to_unsafe,
        LibC::SizeT.new(secret.size)
      )

      Ngtcp2.check_error(result, "Failed to derive and install TX key") if result != 0
      {tx_secret, tx_key, tx_iv, tx_hp_key}
    end

    # Initialize AEAD context for encryption
    #
    # ```
    # aead_ctx = LibNgtcp2::CryptoAeadCtx.new
    # aead = get_aead()
    # key = Random::Secure.random_bytes(16)
    # Ngtcp2::CryptoUtils.aead_ctx_encrypt_init(pointerof(aead_ctx), aead, key)
    # ```
    def self.aead_ctx_encrypt_init(
      aead_ctx : Pointer(LibNgtcp2::CryptoAeadCtx),
      aead : Pointer(LibNgtcp2::CryptoAead),
      key : Bytes,
      ivlen : Int32,
    ) : Nil
      result = LibCryptoOssl.ngtcp2_crypto_aead_ctx_encrypt_init(
        aead_ctx,
        aead,
        key.to_unsafe,
        LibC::SizeT.new(ivlen)
      )
      Ngtcp2.check_error(result, "Failed to initialize AEAD encryption context") if result != 0
    end

    # Initialize AEAD context for decryption
    #
    # ```
    # aead_ctx = LibNgtcp2::CryptoAeadCtx.new
    # aead = get_aead()
    # key = get_decryption_key()
    # Ngtcp2::CryptoUtils.aead_ctx_decrypt_init(pointerof(aead_ctx), aead, key)
    # ```
    def self.aead_ctx_decrypt_init(
      aead_ctx : Pointer(LibNgtcp2::CryptoAeadCtx),
      aead : Pointer(LibNgtcp2::CryptoAead),
      key : Bytes,
      ivlen : Int32,
    ) : Nil
      result = LibCryptoOssl.ngtcp2_crypto_aead_ctx_decrypt_init(
        aead_ctx,
        aead,
        key.to_unsafe,
        LibC::SizeT.new(ivlen)
      )
      Ngtcp2.check_error(result, "Failed to initialize AEAD decryption context") if result != 0
    end

    # Free AEAD context
    #
    # ```
    # Ngtcp2::CryptoUtils.aead_ctx_free(aead_ctx)
    # ```
    def self.aead_ctx_free(aead_ctx : Pointer(LibNgtcp2::CryptoAeadCtx)) : Nil
      LibCryptoOssl.ngtcp2_crypto_aead_ctx_free(aead_ctx)
    end

    # Encrypts *plaintext* into *dest* using the given AEAD algorithm, context, *nonce*, and *aad*.
    #
    # Returns `0` on success or a non-zero error code on failure.
    #
    # ```
    # rc = Ngtcp2::CryptoUtils.encrypt(dest, aead, aead_ctx, plaintext, nonce, aad)
    # ```
    def self.encrypt(
      dest : Bytes,
      aead : Pointer(LibNgtcp2::CryptoAead),
      aead_ctx : Pointer(LibNgtcp2::CryptoAeadCtx),
      plaintext : Bytes,
      nonce : Bytes,
      aad : Bytes,
    ) : Int32
      result = LibCryptoOssl.ngtcp2_crypto_encrypt(
        dest.to_unsafe,
        aead,
        aead_ctx,
        plaintext.to_unsafe,
        LibC::SizeT.new(plaintext.size),
        nonce.to_unsafe,
        LibC::SizeT.new(nonce.size),
        aad.to_unsafe,
        LibC::SizeT.new(aad.size)
      )
      result
    end

    # Decrypts *ciphertext* into *dest* using the given AEAD algorithm, context, *nonce*, and *aad*.
    #
    # Returns `0` on success or a non-zero error code on failure.
    #
    # ```
    # rc = Ngtcp2::CryptoUtils.decrypt(dest, aead, aead_ctx, ciphertext, nonce, aad)
    # ```
    def self.decrypt(
      dest : Bytes,
      aead : Pointer(LibNgtcp2::CryptoAead),
      aead_ctx : Pointer(LibNgtcp2::CryptoAeadCtx),
      ciphertext : Bytes,
      nonce : Bytes,
      aad : Bytes,
    ) : Int32
      result = LibCryptoOssl.ngtcp2_crypto_decrypt(
        dest.to_unsafe,
        aead,
        aead_ctx,
        ciphertext.to_unsafe,
        LibC::SizeT.new(ciphertext.size),
        nonce.to_unsafe,
        LibC::SizeT.new(nonce.size),
        aad.to_unsafe,
        LibC::SizeT.new(aad.size)
      )
      result
    end

    # Generates a 5-byte QUIC header protection mask into *dest* from *sample*.
    #
    # Returns `0` on success or a non-zero error code on failure.
    #
    # ```
    # mask = Bytes.new(5)
    # rc = Ngtcp2::CryptoUtils.hp_mask(mask, hp, hp_ctx, sample)
    # ```
    def self.hp_mask(
      dest : Bytes,
      hp : Pointer(LibNgtcp2::CryptoCipher),
      hp_ctx : Pointer(LibNgtcp2::CryptoCipherCtx),
      sample : Bytes,
    ) : Int32
      result = LibCryptoOssl.ngtcp2_crypto_hp_mask(
        dest.to_unsafe,
        hp,
        hp_ctx,
        sample.to_unsafe
      )
      result
    end

    # Feeds incoming `CRYPTO` frame *data* at *encryption_level* into the TLS stack.
    #
    # Returns `0` on success or a negative error code preserving TLS alert details.
    #
    # ```
    # rc = Ngtcp2::CryptoUtils.read_write_crypto_data(
    #   connection,
    #   Ngtcp2::LibNgtcp2::EncryptionLevel::Initial,
    #   crypto_frame_bytes
    # )
    # ```
    def self.read_write_crypto_data(
      conn : Connection,
      encryption_level : LibNgtcp2::EncryptionLevel,
      data : Bytes,
    ) : Int32
      LibCryptoOssl.ngtcp2_crypto_read_write_crypto_data(
        conn.to_unsafe,
        encryption_level,
        data.to_unsafe,
        LibC::SizeT.new(data.size)
      )
    end

    # Write a CONNECTION_CLOSE packet
    #
    # This generates a CONNECTION_CLOSE packet for stateless connection
    # rejection (e.g., after retry token validation failure).
    #
    # Returns the number of bytes written, or nil on error.
    #
    # ```
    # buffer = Bytes.new(1500)
    # if written = Ngtcp2::CryptoUtils.write_connection_close(
    #      buffer,
    #      version: LibNgtcp2::NGTCP2_PROTO_VER_V1,
    #      dcid: client_dcid,
    #      scid: server_scid,
    #      error_code: LibNgtcp2::NGTCP2_INVALID_TOKEN,
    #      reason: "Invalid retry token"
    #    )
    #   send_udp_packet(buffer[0, written])
    # end
    # ```
    def self.write_connection_close(
      buffer : Bytes,
      version : UInt32,
      dcid : ConnectionID,
      scid : ConnectionID,
      error_code : UInt64,
      reason : String,
    ) : Int32?
      reason_bytes = reason.to_slice

      written = LibCryptoOssl.ngtcp2_crypto_write_connection_close(
        buffer.to_unsafe,
        LibC::SizeT.new(buffer.size),
        version,
        dcid.to_unsafe,
        scid.to_unsafe,
        error_code,
        reason_bytes.to_unsafe,
        LibC::SizeT.new(reason_bytes.size)
      )

      return nil if written < 0
      written.to_i32
    end

    # Writes an encrypted QUIC Retry packet into *buffer* using the crypto backend.
    #
    # Returns the number of bytes written, or `nil` on error.
    #
    # ```
    # buf = Bytes.new(1500)
    # if written = Ngtcp2::CryptoUtils.write_retry(buf, 0x00000001_u32, dcid, scid, odcid, token)
    #   socket.send(buf[0, written])
    # end
    # ```
    def self.write_retry(
      buffer : Bytes,
      version : UInt32,
      dcid : ConnectionID,
      scid : ConnectionID,
      odcid : ConnectionID,
      token : Bytes,
    ) : Int32?
      written = LibCryptoOssl.ngtcp2_crypto_write_retry(
        buffer.to_unsafe,
        LibC::SizeT.new(buffer.size),
        version,
        dcid.to_unsafe,
        scid.to_unsafe,
        odcid.to_unsafe,
        token.to_unsafe,
        LibC::SizeT.new(token.size)
      )

      return nil if written < 0
      written.to_i32
    end
  end
end
