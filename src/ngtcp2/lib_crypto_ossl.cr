require "openssl"

module Ngtcp2
  # OpenSSL-specific crypto library bindings
  {% begin %}
    {% config_path = "#{__DIR__}/../../ext/build-config" %}
    {% config = read_file?(config_path) || "" %}
    {% ngtcp2_static = config.includes?("NGTCP2_STATIC=true") %}

    {% if ngtcp2_static %}
      # Use built ngtcp2_crypto_ossl shared library with rpath
      # The shared library handles its own OpenSSL dependency (embedded if built with static OpenSSL)
      @[Link(ldflags: "-L#{__DIR__}/../../ext/install/lib -lngtcp2_crypto_ossl -Wl,-rpath,#{__DIR__}/../../ext/install/lib")]
    {% else %}
      # Use system ngtcp2_crypto_ossl via pkg-config
      @[Link(ldflags: "`pkg-config --libs libngtcp2_crypto_ossl || printf %s '-lngtcp2_crypto_ossl'`")]
    {% end %}
  {% end %}

  # OpenSSL-specific library bindings for ngtcp2_crypto_ossl
  # This includes both OpenSSL-specific functions and the backend-agnostic crypto interface
  # :nodoc:
  lib LibCryptoOssl
    alias SSL = Void
    alias CryptoOsslCtx = Void
    alias GetConnCallback = Pointer(CryptoConnRef) -> Pointer(Void)

    # ngtcp2_crypto_conn_ref links SSL to ngtcp2_conn
    struct CryptoConnRef
      get_conn : GetConnCallback
      user_data : Void*
    end

    # Crypto-specific error codes
    ERR_TLS_WANT_X509_LOOKUP     = -10001
    ERR_TLS_WANT_CLIENT_HELLO_CB = -10002

    # Token magic bytes for identifying token types
    @[Flags]
    enum CryptoTokenMagic : UInt8
      Retry   = 0xb6
      Retry2  = 0xb7
      Regular = 0x36
    end

    # Crypto library-specific error codes
    enum CryptoLibError : Int32
      Internal        = -201
      UnreadableToken = -202
      VerifyToken     = -203
      NoMem           = -501
    end

    # Token size constants
    CRYPTO_TOKEN_RAND_DATALEN   = 16
    CRYPTO_MAX_RETRY_TOKENLEN   = 1 + 1 + LibNgtcp2::NGTCP2_MAX_CIDLEN + 8 + 16 + CRYPTO_TOKEN_RAND_DATALEN      # 62 bytes
    CRYPTO_MAX_RETRY_TOKENLEN2  = 1 + 28 + 1 + LibNgtcp2::NGTCP2_MAX_CIDLEN + 8 + 16 + CRYPTO_TOKEN_RAND_DATALEN # 90 bytes
    CRYPTO_MAX_REGULAR_TOKENLEN = 1 + 1 + 28 + 8 + 16 + CRYPTO_TOKEN_RAND_DATALEN                                # 70 bytes

    # Initialization
    fun ngtcp2_crypto_ossl_init : Int32

    # OpenSSL-specific configuration
    fun ngtcp2_crypto_ossl_configure_client_session(ssl : Pointer(Void)) : Int32
    fun ngtcp2_crypto_ossl_configure_server_session(ssl : Pointer(Void)) : Int32

    # Encryption level conversion helpers
    fun ngtcp2_crypto_ossl_from_ossl_encryption_level(ossl_level : UInt32) : LibNgtcp2::EncryptionLevel
    fun ngtcp2_crypto_ossl_from_ngtcp2_encryption_level(encryption_level : LibNgtcp2::EncryptionLevel) : UInt32

    # ngtcp2_crypto_ossl_ctx - per-connection crypto context
    fun ngtcp2_crypto_ossl_ctx_new(pctx : Pointer(Pointer(CryptoOsslCtx)), user_data : Void*) : Int32
    fun ngtcp2_crypto_ossl_ctx_del(ctx : Pointer(CryptoOsslCtx)) : Void
    fun ngtcp2_crypto_ossl_ctx_set_ssl(ctx : Pointer(CryptoOsslCtx), ssl : Pointer(Void)) : Void
    fun ngtcp2_crypto_ossl_ctx_get_ssl(ctx : Pointer(CryptoOsslCtx)) : Pointer(Void)

    # Pre-defined callbacks for ngtcp2 - these handle the crypto operations
    fun ngtcp2_crypto_client_initial_cb(conn : Pointer(LibNgtcp2::Conn), user_data : Void*) : Int32
    fun ngtcp2_crypto_recv_client_initial_cb(conn : Pointer(LibNgtcp2::Conn), dcid : Pointer(LibNgtcp2::CID), user_data : Void*) : Int32
    fun ngtcp2_crypto_recv_crypto_data_cb(conn : Pointer(LibNgtcp2::Conn), crypto_level : Int32, offset : UInt64, data : UInt8*, datalen : LibC::SizeT, user_data : Void*) : Int32
    fun ngtcp2_crypto_encrypt_cb(dest : UInt8*, aead : Pointer(Void), aead_ctx : Pointer(Void), plaintext : UInt8*, plaintextlen : LibC::SizeT, nonce : UInt8*, noncelen : LibC::SizeT, aad : UInt8*, aadlen : LibC::SizeT) : Int32
    fun ngtcp2_crypto_decrypt_cb(dest : UInt8*, aead : Pointer(Void), aead_ctx : Pointer(Void), ciphertext : UInt8*, ciphertextlen : LibC::SizeT, nonce : UInt8*, noncelen : LibC::SizeT, aad : UInt8*, aadlen : LibC::SizeT) : Int32
    fun ngtcp2_crypto_hp_mask_cb(dest : UInt8*, hp : Pointer(Void), hp_ctx : Pointer(Void), sample : UInt8*) : Int32
    fun ngtcp2_crypto_recv_retry_cb(conn : Pointer(LibNgtcp2::Conn), hd : Pointer(Void), user_data : Void*) : Int32
    fun ngtcp2_crypto_update_key_cb(conn : Pointer(LibNgtcp2::Conn), rx_secret : UInt8*, tx_secret : UInt8*, rx_aead_ctx : Pointer(Void), rx_iv : UInt8*, tx_aead_ctx : Pointer(Void), tx_iv : UInt8*, current_rx_secret : UInt8*, current_tx_secret : UInt8*, secretlen : LibC::SizeT, user_data : Void*) : Int32
    fun ngtcp2_crypto_delete_crypto_aead_ctx_cb(conn : Pointer(LibNgtcp2::Conn), aead_ctx : Pointer(Void), user_data : Void*) : Void
    fun ngtcp2_crypto_delete_crypto_cipher_ctx_cb(conn : Pointer(LibNgtcp2::Conn), cipher_ctx : Pointer(Void), user_data : Void*) : Void
    fun ngtcp2_crypto_get_path_challenge_data_cb(conn : Pointer(LibNgtcp2::Conn), data : UInt8*, user_data : Void*) : Int32
    fun ngtcp2_crypto_version_negotiation_cb(version : UInt32, client : UInt8*, server : UInt8*, user_data : Void*) : Int32

    # Core Crypto Functions (ngtcp2_crypto.h)
    fun ngtcp2_crypto_ctx_tls(ctx : Pointer(LibNgtcp2::CryptoCtx), tls_native_handle : Pointer(Void)) : Pointer(LibNgtcp2::CryptoCtx)
    fun ngtcp2_crypto_ctx_tls_early(ctx : Pointer(LibNgtcp2::CryptoCtx), tls_native_handle : Pointer(Void)) : Pointer(LibNgtcp2::CryptoCtx)
    fun ngtcp2_crypto_md_init(md : Pointer(LibNgtcp2::CryptoMd), native_handle : Pointer(Void)) : Pointer(LibNgtcp2::CryptoMd)
    fun ngtcp2_crypto_md_hashlen(md : Pointer(LibNgtcp2::CryptoMd)) : LibC::SizeT
    fun ngtcp2_crypto_aead_keylen(aead : Pointer(LibNgtcp2::CryptoAead)) : LibC::SizeT
    fun ngtcp2_crypto_aead_noncelen(aead : Pointer(LibNgtcp2::CryptoAead)) : LibC::SizeT
    fun ngtcp2_crypto_packet_protection_ivlen(aead : Pointer(LibNgtcp2::CryptoAead)) : LibC::SizeT

    # HKDF Functions
    fun ngtcp2_crypto_hkdf_extract(dest : UInt8*, md : Pointer(LibNgtcp2::CryptoMd), secret : UInt8*, secretlen : LibC::SizeT, salt : UInt8*, saltlen : LibC::SizeT) : Int32
    fun ngtcp2_crypto_hkdf_expand(dest : UInt8*, destlen : LibC::SizeT, md : Pointer(LibNgtcp2::CryptoMd), secret : UInt8*, secretlen : LibC::SizeT, info : UInt8*, infolen : LibC::SizeT) : Int32
    fun ngtcp2_crypto_hkdf(dest : UInt8*, destlen : LibC::SizeT, md : Pointer(LibNgtcp2::CryptoMd), secret : UInt8*, secretlen : LibC::SizeT, salt : UInt8*, saltlen : LibC::SizeT, info : UInt8*, infolen : LibC::SizeT) : Int32

    # Key Derivation
    fun ngtcp2_crypto_derive_and_install_rx_key(conn : Pointer(LibNgtcp2::Conn), rx_secret : UInt8*, rx_key : UInt8*, rx_iv : UInt8*, rx_hp_key : UInt8*, level : LibNgtcp2::EncryptionLevel, secret : UInt8*, secretlen : LibC::SizeT) : Int32
    fun ngtcp2_crypto_derive_and_install_tx_key(conn : Pointer(LibNgtcp2::Conn), tx_secret : UInt8*, tx_key : UInt8*, tx_iv : UInt8*, tx_hp_key : UInt8*, level : LibNgtcp2::EncryptionLevel, secret : UInt8*, secretlen : LibC::SizeT) : Int32
    fun ngtcp2_crypto_update_key(conn : Pointer(LibNgtcp2::Conn), rx_secret : UInt8*, tx_secret : UInt8*, rx_aead_ctx : Pointer(LibNgtcp2::CryptoAeadCtx), rx_key : UInt8*, rx_iv : UInt8*, tx_aead_ctx : Pointer(LibNgtcp2::CryptoAeadCtx), tx_key : UInt8*, tx_iv : UInt8*, current_rx_secret : UInt8*, current_tx_secret : UInt8*, secretlen : LibC::SizeT) : Int32

    # Token Functions
    fun ngtcp2_crypto_generate_stateless_reset_token(token : UInt8*, secret : UInt8*, secretlen : LibC::SizeT, cid : Pointer(LibNgtcp2::CID)) : Int32

    # Retry token generation/verification (v1)
    fun ngtcp2_crypto_generate_retry_token(token : UInt8*, secret : UInt8*, secretlen : LibC::SizeT, version : UInt32, remote_addr : LibC::Sockaddr*, remote_addrlen : LibC::SocklenT, retry_scid : Pointer(LibNgtcp2::CID), odcid : Pointer(LibNgtcp2::CID), ts : UInt64) : LibC::SSizeT
    fun ngtcp2_crypto_verify_retry_token(odcid : Pointer(LibNgtcp2::CID), token : UInt8*, tokenlen : LibC::SizeT, secret : UInt8*, secretlen : LibC::SizeT, version : UInt32, remote_addr : LibC::Sockaddr*, remote_addrlen : LibC::SocklenT, dcid : Pointer(LibNgtcp2::CID), timeout : UInt64, ts : UInt64) : Int32

    # Retry token generation/verification (v2)
    fun ngtcp2_crypto_generate_retry_token2(token : UInt8*, secret : UInt8*, secretlen : LibC::SizeT, version : UInt32, remote_addr : LibC::Sockaddr*, remote_addrlen : LibC::SocklenT, retry_scid : Pointer(LibNgtcp2::CID), odcid : Pointer(LibNgtcp2::CID), ts : UInt64) : LibC::SSizeT
    fun ngtcp2_crypto_verify_retry_token2(odcid : Pointer(LibNgtcp2::CID), token : UInt8*, tokenlen : LibC::SizeT, secret : UInt8*, secretlen : LibC::SizeT, version : UInt32, remote_addr : LibC::Sockaddr*, remote_addrlen : LibC::SocklenT, dcid : Pointer(LibNgtcp2::CID), timeout : UInt64, ts : UInt64) : Int32

    # Regular token generation/verification (v1)
    fun ngtcp2_crypto_generate_regular_token(token : UInt8*, secret : UInt8*, secretlen : LibC::SizeT, remote_addr : LibC::Sockaddr*, remote_addrlen : LibC::SocklenT, ts : UInt64) : LibC::SSizeT
    fun ngtcp2_crypto_verify_regular_token(token : UInt8*, tokenlen : LibC::SizeT, secret : UInt8*, secretlen : LibC::SizeT, remote_addr : LibC::Sockaddr*, remote_addrlen : LibC::SocklenT, timeout : UInt64, ts : UInt64) : Int32

    # Regular token generation/verification (v2 - with custom data)
    fun ngtcp2_crypto_generate_regular_token2(token : UInt8*, secret : UInt8*, secretlen : LibC::SizeT, remote_addr : LibC::Sockaddr*, remote_addrlen : LibC::SocklenT, data : Void*, datalen : LibC::SizeT, ts : UInt64) : LibC::SSizeT
    fun ngtcp2_crypto_verify_regular_token2(data : Void*, max_datalen : LibC::SizeT, token : UInt8*, tokenlen : LibC::SizeT, secret : UInt8*, secretlen : LibC::SizeT, remote_addr : LibC::Sockaddr*, remote_addrlen : LibC::SocklenT, timeout : UInt64, ts : UInt64) : LibC::SSizeT

    # Helper Functions
    fun ngtcp2_crypto_write_connection_close(dest : UInt8*, destlen : LibC::SizeT, version : UInt32, dcid : Pointer(LibNgtcp2::CID), scid : Pointer(LibNgtcp2::CID), error_code : UInt64, reason : UInt8*, reasonlen : LibC::SizeT) : LibC::SSizeT
    fun ngtcp2_crypto_write_retry(dest : UInt8*, destlen : LibC::SizeT, version : UInt32, dcid : Pointer(LibNgtcp2::CID), scid : Pointer(LibNgtcp2::CID), odcid : Pointer(LibNgtcp2::CID), token : UInt8*, tokenlen : LibC::SizeT) : LibC::SSizeT
    fun ngtcp2_crypto_aead_ctx_encrypt_init(aead_ctx : Pointer(LibNgtcp2::CryptoAeadCtx), aead : Pointer(LibNgtcp2::CryptoAead), key : UInt8*, ivlen : LibC::SizeT) : Int32
    fun ngtcp2_crypto_aead_ctx_decrypt_init(aead_ctx : Pointer(LibNgtcp2::CryptoAeadCtx), aead : Pointer(LibNgtcp2::CryptoAead), key : UInt8*, ivlen : LibC::SizeT) : Int32
    fun ngtcp2_crypto_aead_ctx_free(aead_ctx : Pointer(LibNgtcp2::CryptoAeadCtx)) : Void
    fun ngtcp2_crypto_read_write_crypto_data(conn : Pointer(LibNgtcp2::Conn), encryption_level : LibNgtcp2::EncryptionLevel, data : UInt8*, datalen : LibC::SizeT) : Int32

    # Encryption/Decryption
    fun ngtcp2_crypto_encrypt(dest : UInt8*, aead : Pointer(LibNgtcp2::CryptoAead), aead_ctx : Pointer(LibNgtcp2::CryptoAeadCtx), plaintext : UInt8*, plaintextlen : LibC::SizeT, nonce : UInt8*, noncelen : LibC::SizeT, aad : UInt8*, aadlen : LibC::SizeT) : Int32
    fun ngtcp2_crypto_decrypt(dest : UInt8*, aead : Pointer(LibNgtcp2::CryptoAead), aead_ctx : Pointer(LibNgtcp2::CryptoAeadCtx), ciphertext : UInt8*, ciphertextlen : LibC::SizeT, nonce : UInt8*, noncelen : LibC::SizeT, aad : UInt8*, aadlen : LibC::SizeT) : Int32
    fun ngtcp2_crypto_hp_mask(dest : UInt8*, hp : Pointer(LibNgtcp2::CryptoCipher), hp_ctx : Pointer(LibNgtcp2::CryptoCipherCtx), sample : UInt8*) : Int32
  end
end
