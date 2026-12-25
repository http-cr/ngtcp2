require "./lib_ngtcp2"

module Ngtcp2
  {% begin %}
    @[::Link(ldflags: {{ Link::CRYPTO }})]
  {% end %}
  # :nodoc:
  #
  # Raw bindings to the parts of libngtcp2_crypto_ossl this shard uses, checked
  # against the installed headers by `spec/ngtcp2/abi_spec.cr`.
  lib LibNgtcp2Crypto
    ERR_UNREADABLE_TOKEN = -202
    ERR_VERIFY_TOKEN     = -203

    TOKEN_MAGIC_RETRY2   = 0xb7_u8
    TOKEN_MAGIC_REGULAR  = 0x36_u8
    MAX_RETRY_TOKENLEN2  = 1 + sizeof(LibNgtcp2::SockaddrUnion) + 1 + 20 + 8 + 16 + 16
    MAX_REGULAR_TOKENLEN = 1 + 8 + 16 + 16

    type OsslCtx = Void

    alias GetConn = ConnRef* -> LibNgtcp2::Conn*

    struct ConnRef
      get_conn : GetConn
      user_data : Void*
    end

    fun ossl_init = ngtcp2_crypto_ossl_init : Int32
    fun ossl_configure_client_session = ngtcp2_crypto_ossl_configure_client_session(ssl : LibSSL::SSL) : Int32
    fun ossl_configure_server_session = ngtcp2_crypto_ossl_configure_server_session(ssl : LibSSL::SSL) : Int32
    fun ossl_ctx_new = ngtcp2_crypto_ossl_ctx_new(pctx : OsslCtx**, ssl : LibSSL::SSL) : Int32
    fun ossl_ctx_del = ngtcp2_crypto_ossl_ctx_del(ctx : OsslCtx*)

    fun client_initial_cb = ngtcp2_crypto_client_initial_cb(conn : LibNgtcp2::Conn*, user_data : Void*) : Int32
    fun recv_client_initial_cb = ngtcp2_crypto_recv_client_initial_cb(conn : LibNgtcp2::Conn*, dcid : LibNgtcp2::CID*, user_data : Void*) : Int32
    fun recv_crypto_data_cb = ngtcp2_crypto_recv_crypto_data_cb(conn : LibNgtcp2::Conn*, encryption_level : EncryptionLevel, offset : UInt64, data : UInt8*, datalen : LibC::SizeT, user_data : Void*) : Int32
    fun encrypt_cb = ngtcp2_crypto_encrypt_cb(dest : UInt8*, aead : LibNgtcp2::CryptoAead*, aead_ctx : LibNgtcp2::CryptoAeadCtx*, plaintext : UInt8*, plaintextlen : LibC::SizeT, nonce : UInt8*, noncelen : LibC::SizeT, aad : UInt8*, aadlen : LibC::SizeT) : Int32
    fun decrypt_cb = ngtcp2_crypto_decrypt_cb(dest : UInt8*, aead : LibNgtcp2::CryptoAead*, aead_ctx : LibNgtcp2::CryptoAeadCtx*, ciphertext : UInt8*, ciphertextlen : LibC::SizeT, nonce : UInt8*, noncelen : LibC::SizeT, aad : UInt8*, aadlen : LibC::SizeT) : Int32
    fun hp_mask_cb = ngtcp2_crypto_hp_mask_cb(dest : UInt8*, hp : LibNgtcp2::CryptoCipher*, hp_ctx : LibNgtcp2::CryptoCipherCtx*, sample : UInt8*) : Int32
    fun recv_retry_cb = ngtcp2_crypto_recv_retry_cb(conn : LibNgtcp2::Conn*, hd : LibNgtcp2::PktHd*, user_data : Void*) : Int32
    fun update_key_cb = ngtcp2_crypto_update_key_cb(conn : LibNgtcp2::Conn*, rx_secret : UInt8*, tx_secret : UInt8*, rx_aead_ctx : LibNgtcp2::CryptoAeadCtx*, rx_iv : UInt8*, tx_aead_ctx : LibNgtcp2::CryptoAeadCtx*, tx_iv : UInt8*, current_rx_secret : UInt8*, current_tx_secret : UInt8*, secretlen : LibC::SizeT, user_data : Void*) : Int32
    fun delete_crypto_aead_ctx_cb = ngtcp2_crypto_delete_crypto_aead_ctx_cb(conn : LibNgtcp2::Conn*, aead_ctx : LibNgtcp2::CryptoAeadCtx*, user_data : Void*)
    fun delete_crypto_cipher_ctx_cb = ngtcp2_crypto_delete_crypto_cipher_ctx_cb(conn : LibNgtcp2::Conn*, cipher_ctx : LibNgtcp2::CryptoCipherCtx*, user_data : Void*)
    fun get_path_challenge_data2_cb = ngtcp2_crypto_get_path_challenge_data2_cb(conn : LibNgtcp2::Conn*, data : LibNgtcp2::PathChallengeData*, user_data : Void*) : Int32
    fun version_negotiation_cb = ngtcp2_crypto_version_negotiation_cb(conn : LibNgtcp2::Conn*, version : UInt32, client_dcid : LibNgtcp2::CID*, user_data : Void*) : Int32

    fun generate_stateless_reset_token = ngtcp2_crypto_generate_stateless_reset_token(token : UInt8*, secret : UInt8*, secretlen : LibC::SizeT, cid : LibNgtcp2::CID*) : Int32
    fun generate_retry_token2 = ngtcp2_crypto_generate_retry_token2(token : UInt8*, secret : UInt8*, secretlen : LibC::SizeT, version : UInt32, remote_addr : LibC::Sockaddr*, remote_addrlen : LibC::SocklenT, retry_scid : LibNgtcp2::CID*, odcid : LibNgtcp2::CID*, ts : UInt64) : LibC::SSizeT
    fun verify_retry_token2 = ngtcp2_crypto_verify_retry_token2(odcid : LibNgtcp2::CID*, token : UInt8*, tokenlen : LibC::SizeT, secret : UInt8*, secretlen : LibC::SizeT, version : UInt32, remote_addr : LibC::Sockaddr*, remote_addrlen : LibC::SocklenT, dcid : LibNgtcp2::CID*, timeout : UInt64, ts : UInt64) : Int32
    fun generate_regular_token2 = ngtcp2_crypto_generate_regular_token2(token : UInt8*, secret : UInt8*, secretlen : LibC::SizeT, remote_addr : LibC::Sockaddr*, remote_addrlen : LibC::SocklenT, data : Void*, datalen : LibC::SizeT, ts : UInt64) : LibC::SSizeT
    fun verify_regular_token2 = ngtcp2_crypto_verify_regular_token2(data : Void*, max_datalen : LibC::SizeT, token : UInt8*, tokenlen : LibC::SizeT, secret : UInt8*, secretlen : LibC::SizeT, remote_addr : LibC::Sockaddr*, remote_addrlen : LibC::SocklenT, timeout : UInt64, ts : UInt64) : LibC::SSizeT

    fun write_connection_close = ngtcp2_crypto_write_connection_close(dest : UInt8*, destlen : LibC::SizeT, version : UInt32, dcid : LibNgtcp2::CID*, scid : LibNgtcp2::CID*, error_code : UInt64, reason : UInt8*, reasonlen : LibC::SizeT) : LibC::SSizeT
    fun write_retry = ngtcp2_crypto_write_retry(dest : UInt8*, destlen : LibC::SizeT, version : UInt32, dcid : LibNgtcp2::CID*, scid : LibNgtcp2::CID*, odcid : LibNgtcp2::CID*, token : UInt8*, tokenlen : LibC::SizeT) : LibC::SSizeT
  end
end
