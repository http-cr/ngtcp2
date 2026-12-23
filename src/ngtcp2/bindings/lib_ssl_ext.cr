require "openssl"

module Ngtcp2
  # Additional OpenSSL functions needed for QUIC
  # These are macros in OpenSSL, so we need to bind to the underlying functions
  # Note: No @[Link("ssl")] needed - already linked via `require "openssl"`
  # :nodoc:
  lib LibSSLExt
    # SSL_set_tlsext_host_name is a macro that calls SSL_ctrl
    SSL_CTRL_SET_TLSEXT_HOSTNAME = 55
    TLSEXT_NAMETYPE_HOST_NAME    =  0

    fun SSL_set_ex_data(ssl : LibSSL::SSL, idx : Int32, data : Void*) : Int32
    fun SSL_get_ex_data(ssl : LibSSL::SSL, idx : Int32) : Void*
    fun SSL_set_connect_state(ssl : LibSSL::SSL) : Void
    fun SSL_set_accept_state(ssl : LibSSL::SSL) : Void
    fun SSL_ctrl(ssl : LibSSL::SSL, cmd : Int32, larg : Int64, parg : Void*) : Int64
    fun SSL_free(ssl : LibSSL::SSL) : Void

    # Session management (for 0-RTT session ticket extraction/restoration)
    fun SSL_set_session(ssl : LibSSL::SSL, session : Void*) : Int32
    fun SSL_get1_session(ssl : LibSSL::SSL) : Void*
    fun SSL_SESSION_free(session : Void*) : Void
    fun SSL_SESSION_up_ref(session : Void*) : Int32

    # Session serialization/deserialization
    fun i2d_SSL_SESSION(session : Void*, pp : UInt8**) : Int32
    fun d2i_SSL_SESSION(session_ptr : Void**, pp : UInt8**, len : LibC::Long) : Void*

    # Early data status (for checking 0-RTT status)
    fun SSL_get_early_data_status(ssl : LibSSL::SSL) : Int32

    # Early data status codes
    SSL_EARLY_DATA_NOT_SENT = 0
    SSL_EARLY_DATA_REJECTED = 1
    SSL_EARLY_DATA_ACCEPTED = 2
  end
end
