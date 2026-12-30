require "./link"

module Ngtcp2
  {% begin %}
    @[::Link(ldflags: {{ Link::OPENSSL }})]
  {% end %}
  # :nodoc:
  #
  # OpenSSL functions that Crystal's own bindings lack. `SSL_set_quic_tls_*`
  # exists since OpenSSL 3.5; referencing it from Crystal makes linking against
  # an older libssl fail instead of misbehaving.
  lib LibOpenSSLExt
    CTRL_SET_TLSEXT_HOSTNAME   =     55
    CTRL_SET_SESS_CACHE_MODE   =     44
    CTRL_SET_MIN_PROTO_VERSION =    123
    CTRL_GET_VERIFY_CERT_STORE =    137
    TLS1_3_VERSION             = 0x0304

    SESS_CACHE_CLIENT      = 0x0001
    SESS_CACHE_NO_INTERNAL = 0x0300

    TLSEXT_ERR_OK          = 0
    TLSEXT_ERR_ALERT_FATAL = 2
    TLSEXT_ERR_NOACK       = 3

    SENT_SHUTDOWN     = 1
    RECEIVED_SHUTDOWN = 2

    CLIENT_HELLO_SUCCESS                  =   1
    CLIENT_HELLO_ERROR                    =   0
    TLSEXT_TYPE_SERVER_NAME               =   0
    TLSEXT_TYPE_ALPN                      =  16
    TLSEXT_TYPE_QUIC_TRANSPORT_PARAMETERS =  57
    AD_BAD_CERTIFICATE                    =  42
    AD_ILLEGAL_PARAMETER                  =  47
    AD_INTERNAL_ERROR                     =  80
    AD_MISSING_EXTENSION                  = 109
    AD_CERTIFICATE_REQUIRED               = 116
    AD_NO_APPLICATION_PROTOCOL            = 120

    EX_INDEX_SSL = 0

    ST_CR_ENCRYPTED_EXTENSIONS = 42

    EARLY_DATA_ACCEPTED = 2

    V_ERR_CERT_REJECTED             =      28
    CHECK_FLAG_NO_PARTIAL_WILDCARDS =     0x4
    X509_VP_FLAG_OVERWRITE          = 0x2_u32
    X509_VP_FLAG_RESET_FLAGS        = 0x4_u32

    type Session = Void
    type PKey = Void
    alias ASN1Time = Void
    type CertificateStack = Void
    type ObjectStack = Void
    type X509Object = Void
    type X509CRL = Void
    type Stack = Void
    type ExNew = Void
    type ExDup = Void
    type ExFree = Void
    type VerifyCallback = Void*

    alias HandshakeState = LibC::UInt
    alias ClientHello = LibSSL::SSL, LibC::Int*, Void* -> LibC::Int
    alias NewSession = LibSSL::SSL, Session* -> LibC::Int

    fun version_num = OpenSSL_version_num : LibC::ULong

    fun ctx_sess_set_new_cb = SSL_CTX_sess_set_new_cb(ctx : LibSSL::SSLContext, cb : NewSession)
    fun ctx_get0_param = SSL_CTX_get0_param(ctx : LibSSL::SSLContext) : LibCrypto::X509VerifyParam
    fun ctx_get_security_level = SSL_CTX_get_security_level(ctx : LibSSL::SSLContext) : LibC::Int

    fun set_quic_tls_early_data_enabled = SSL_set_quic_tls_early_data_enabled(ssl : LibSSL::SSL, enabled : LibC::Int) : LibC::Int
    fun set_max_early_data = SSL_set_max_early_data(s : LibSSL::SSL, max_early_data : UInt32) : LibC::Int
    # Unlike most of OpenSSL, returns 0 on success.
    fun set_alpn_protos = SSL_set_alpn_protos(ssl : LibSSL::SSL, protos : UInt8*, protos_len : LibC::UInt) : LibC::Int
    fun set_verify = SSL_set_verify(s : LibSSL::SSL, mode : LibC::Int, callback : VerifyCallback)
    fun get_verify_mode = SSL_get_verify_mode(s : LibSSL::SSL) : LibC::Int
    fun set1_param = SSL_set1_param(ssl : LibSSL::SSL, vpm : LibCrypto::X509VerifyParam) : LibC::Int
    fun get_ssl_ctx = SSL_get_SSL_CTX(ssl : LibSSL::SSL) : LibSSL::SSLContext
    fun get_ex_new_index = CRYPTO_get_ex_new_index(class_index : LibC::Int, argl : LibC::Long, argp : Void*, new_func : ExNew*, dup_func : ExDup*, free_func : ExFree*) : LibC::Int
    fun set_ex_data = SSL_set_ex_data(ssl : LibSSL::SSL, idx : LibC::Int, data : Void*) : LibC::Int
    fun get_ex_data = SSL_get_ex_data(ssl : LibSSL::SSL, idx : LibC::Int) : Void*
    fun set_connect_state = SSL_set_connect_state(ssl : LibSSL::SSL)
    fun set_accept_state = SSL_set_accept_state(ssl : LibSSL::SSL)
    fun set_hostflags = SSL_set_hostflags(ssl : LibSSL::SSL, flags : LibC::UInt)
    fun get_verify_result = SSL_get_verify_result(ssl : LibSSL::SSL) : LibC::Long
    fun get_early_data_status = SSL_get_early_data_status(ssl : LibSSL::SSL) : LibC::Int
    fun export_keying_material = SSL_export_keying_material(s : LibSSL::SSL, out : UInt8*, olen : LibC::SizeT, label : LibC::Char*, llen : LibC::SizeT, context : UInt8*, contextlen : LibC::SizeT, use_context : LibC::Int) : LibC::Int
    fun get_state = SSL_get_state(ssl : LibSSL::SSL) : HandshakeState
    fun session_reused = SSL_session_reused(ssl : LibSSL::SSL) : LibC::Int
    fun set_session = SSL_set_session(ssl : LibSSL::SSL, session : Session*) : LibC::Int
    fun set_session_id_context = SSL_set_session_id_context(ssl : LibSSL::SSL, sid_ctx : UInt8*, sid_ctx_len : LibC::UInt) : LibC::Int
    fun set_shutdown = SSL_set_shutdown(ssl : LibSSL::SSL, mode : LibC::Int)
    fun session_free = SSL_SESSION_free(session : Session*)
    fun session_get_max_early_data = SSL_SESSION_get_max_early_data(session : Session*) : UInt32
    fun i2d_session = i2d_SSL_SESSION(session : Session*, pp : UInt8**) : LibC::Int
    fun d2i_session = d2i_SSL_SESSION(session : Session**, pp : UInt8**, length : LibC::Long) : Session*

    fun get_ex_data_x509_store_ctx_idx = SSL_get_ex_data_X509_STORE_CTX_idx : LibC::Int
    fun x509_store_ctx_get_ex_data = X509_STORE_CTX_get_ex_data(ctx : LibCrypto::X509_STORE_CTX, idx : LibC::Int) : Void*
    fun x509_store_ctx_get0_cert = X509_STORE_CTX_get0_cert(ctx : LibCrypto::X509_STORE_CTX) : LibCrypto::X509
    fun x509_store_ctx_set_error = X509_STORE_CTX_set_error(ctx : LibCrypto::X509_STORE_CTX, error : LibC::Int)
    fun x509_store_get1_all_certs = X509_STORE_get1_all_certs(xs : LibCrypto::X509_STORE) : CertificateStack*
    fun x509_store_get1_objects = X509_STORE_get1_objects(xs : LibCrypto::X509_STORE) : ObjectStack*
    fun x509_object_get0_crl = X509_OBJECT_get0_X509_CRL(a : X509Object*) : X509CRL*
    fun x509_object_free = X509_OBJECT_free(a : X509Object*)
    fun i2d_x509_crl = i2d_X509_CRL(a : X509CRL*, out : UInt8**) : LibC::Int
    fun x509_store_get0_param = X509_STORE_get0_param(xs : LibCrypto::X509_STORE) : LibCrypto::X509VerifyParam
    fun x509_store_get_verify_cb = X509_STORE_get_verify_cb(xs : LibCrypto::X509_STORE) : VerifyCallback
    fun x509_verify_param_get_flags = X509_VERIFY_PARAM_get_flags(param : LibCrypto::X509VerifyParam) : LibC::ULong
    fun x509_verify_param_get_depth = X509_VERIFY_PARAM_get_depth(param : LibCrypto::X509VerifyParam) : LibC::Int
    fun x509_verify_param_get_purpose = X509_VERIFY_PARAM_get_purpose(param : LibCrypto::X509VerifyParam) : LibC::Int
    fun x509_verify_param_get_auth_level = X509_VERIFY_PARAM_get_auth_level(param : LibCrypto::X509VerifyParam) : LibC::Int
    fun x509_verify_param_set_inh_flags = X509_VERIFY_PARAM_set_inh_flags(param : LibCrypto::X509VerifyParam, flags : UInt32) : LibC::Int
    fun ctx_get_verify_callback = SSL_CTX_get_verify_callback(ctx : LibSSL::SSLContext) : VerifyCallback
    fun sk_pop = OPENSSL_sk_pop(st : Stack*) : Void*
    fun x509_verify_cert_error_string = X509_verify_cert_error_string(n : LibC::Long) : LibC::Char*
    fun i2d_x509 = i2d_X509(x : LibCrypto::X509, out : UInt8**) : LibC::Int
    fun d2i_x509 = d2i_X509(x : LibCrypto::X509*, in : UInt8**, len : LibC::Long) : LibCrypto::X509
    fun x509_get0_not_before = X509_get0_notBefore(x : LibCrypto::X509) : ASN1Time*
    fun x509_get0_not_after = X509_get0_notAfter(x : LibCrypto::X509) : ASN1Time*
    fun asn1_time_to_tm = ASN1_TIME_to_tm(s : ASN1Time*, tm : LibC::Tm*) : LibC::Int
    fun x509_get0_pubkey = X509_get0_pubkey(x : LibCrypto::X509) : PKey*
    fun pkey_get0_type_name = EVP_PKEY_get0_type_name(key : PKey*) : LibC::Char*
    fun pkey_get_group_name = EVP_PKEY_get_group_name(pkey : PKey*, name : LibC::Char*, name_sz : LibC::SizeT, gname_len : LibC::SizeT*) : LibC::Int

    fun alert_desc_string_long = SSL_alert_desc_string_long(value : LibC::Int) : LibC::Char*
    fun client_hello_get0_ext = SSL_client_hello_get0_ext(s : LibSSL::SSL, type : LibC::UInt, out : UInt8**, outlen : LibC::SizeT*) : LibC::Int
    fun ctx_set_client_hello_cb = SSL_CTX_set_client_hello_cb(c : LibSSL::SSLContext, cb : ClientHello, arg : Void*)
    fun session_get0_peer = SSL_SESSION_get0_peer(s : Session*) : LibCrypto::X509
    fun get0_peer_certificate = SSL_get0_peer_certificate(s : LibSSL::SSL) : LibCrypto::X509

    fun err_reason_error_string = ERR_reason_error_string(e : LibC::ULong) : LibC::Char*
    fun err_peek_last_error = ERR_peek_last_error : LibC::ULong
    fun err_clear_error = ERR_clear_error
    fun err_peek_error = ERR_peek_error : LibC::ULong
  end
end
