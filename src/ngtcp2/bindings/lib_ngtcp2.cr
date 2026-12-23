module Ngtcp2
  {% begin %}
    {% config_path = "#{__DIR__}/../../../ext/build-config" %}
    {% config = read_file?(config_path) || "" %}
    {% ngtcp2_static = config.includes?("NGTCP2_STATIC=true") %}

    {% if ngtcp2_static %}
      # Use built ngtcp2 shared library with rpath
      @[Link(ldflags: "-L#{__DIR__}/../../../ext/install/lib -lngtcp2 -Wl,-rpath,#{__DIR__}/../../../ext/install/lib")]
    {% else %}
      # Use system ngtcp2 via pkg-config
      @[Link(ldflags: "`pkg-config --libs libngtcp2 || printf %s '-lngtcp2'`")]
    {% end %}
  {% end %}
  # :nodoc:
  lib LibNgtcp2
    NGTCP2_MAX_CIDLEN                         = 20
    NGTCP2_STATELESS_RESET_TOKENLEN           = 16
    NGTCP2_SETTINGS_V1                        =  1
    NGTCP2_SETTINGS_V2                        =  2
    NGTCP2_SETTINGS_V3                        =  3
    NGTCP2_SETTINGS_VERSION                   = NGTCP2_SETTINGS_V3
    NGTCP2_TRANSPORT_PARAMS_V1                = 1
    NGTCP2_TRANSPORT_PARAMS_VERSION           = NGTCP2_TRANSPORT_PARAMS_V1
    NGTCP2_CALLBACKS_V1                       = 1
    NGTCP2_CALLBACKS_V2                       = 2
    NGTCP2_CALLBACKS_VERSION                  = NGTCP2_CALLBACKS_V2
    NGTCP2_PKT_INFO_V1                        = 1
    NGTCP2_PKT_INFO_VERSION                   = NGTCP2_PKT_INFO_V1
    NGTCP2_CONN_INFO_V1                       = 1
    NGTCP2_CONN_INFO_V2                       = 2
    NGTCP2_CONN_INFO_VERSION                  = NGTCP2_CONN_INFO_V2
    NGTCP2_DEFAULT_MAX_RECV_UDP_PAYLOAD_SIZE  =      65527_u32
    NGTCP2_DEFAULT_ACK_DELAY_EXPONENT         =          3_u32
    NGTCP2_DEFAULT_ACTIVE_CONNECTION_ID_LIMIT =          2_u32
    NGTCP2_WRITE_STREAM_FLAG_NONE             =       0x00_u32
    NGTCP2_WRITE_STREAM_FLAG_MORE             =       0x01_u32
    NGTCP2_WRITE_STREAM_FLAG_FIN              =       0x02_u32
    NGTCP2_PROTO_VER_V1                       = 0x00000001_u32
    NGTCP2_PROTO_VER_V2                       = 0x6b3343cf_u32
    NGTCP2_PROTO_VER_MAX                      = NGTCP2_PROTO_VER_V2

    # Time duration helpers (nanosecond precision)
    NGTCP2_SECONDS      = 1_000_000_000_u64
    NGTCP2_MILLISECONDS =     1_000_000_u64
    NGTCP2_MICROSECONDS =         1_000_u64
    NGTCP2_NANOSECONDS  =             1_u64

    alias QlogWrite = Void*, UInt32, Void*, LibC::SizeT -> Void
    alias WritePkt = Pointer(Conn), Path*, PktInfo*, UInt8*, LibC::SizeT, UInt64, Void* -> LibC::SSizeT

    enum CCAlgo : Int32
      RENO  = 0x00
      CUBIC = 0x01
      BBR   = 0x02
    end

    enum TokenType : Int32
      UNKNOWN
      RETRY
      NEW_TOKEN
    end

    enum LibError : Int32
      InvalidArgument           = -201
      NoBuf                     = -202
      Proto                     = -203
      InvalidState              = -204
      AckFrame                  = -205
      StreamIdBlocked           = -206
      StreamInUse               = -207
      StreamDataBlocked         = -208
      FlowControl               = -209
      ConnectionIdLimit         = -210
      StreamLimit               = -211
      FinalSize                 = -212
      Crypto                    = -213
      PktNumExhausted           = -214
      RequiredTransportParam    = -215
      MalformedTransportParam   = -216
      FrameEncoding             = -217
      Decrypt                   = -218
      StreamShutWr              = -219
      StreamNotFound            = -220
      StreamState               = -221
      RecvVersionNegotiation    = -222
      Closing                   = -223
      Draining                  = -224
      TransportParam            = -225
      DiscardPkt                = -226
      ConnIdBlocked             = -227
      Internal                  = -228
      CryptoBufferExceeded      = -229
      WriteMore                 = -230
      Retry                     = -231
      DropConn                  = -232
      AeadLimitReached          = -233
      NoViablePath              = -234
      VersionNegotiation        = -235
      HandshakeTimeout          = -236
      VersionNegotiationFailure = -237
      IdleClose                 = -238
      # Fatal errors (different range)
      Fatal           = -500
      NoMem           = -501
      CallbackFailure = -502

      def fatal? : Bool
        value <= Fatal.value
      end
    end

    enum QuicError : UInt64
      NoError                 =   0x0
      InternalError           =   0x1
      ConnectionRefused       =   0x2
      FlowControlError        =   0x3
      StreamLimitError        =   0x4
      StreamStateError        =   0x5
      FinalSizeError          =   0x6
      FrameEncodingError      =   0x7
      TransportParameterError =   0x8
      ConnectionIdLimitError  =   0x9
      ProtocolViolation       =   0xa
      InvalidToken            =   0xb
      ApplicationError        =   0xc
      CryptoBufferExceeded    =   0xd
      KeyUpdateError          =   0xe
      AeadLimitReached        =   0xf
      NoViablePath            =  0x10
      VersionNegotiationError =  0x11
      CryptoError             = 0x100 # Base for TLS alerts (0x100 + alert)
    end

    @[Flags]
    enum Ecn : UInt8
      NotEct = 0x0 # Not ECN-Capable Transport
      Ect1   = 0x1 # ECN Capable Transport (1)
      Ect0   = 0x2 # ECN Capable Transport (0)
      Ce     = 0x3 # Congestion Experienced
    end

    @[Flags]
    enum PktFlag : UInt8
      None          = 0x00
      LongForm      = 0x01
      FixedBitClear = 0x02
      KeyPhase      = 0x04
    end

    @[Flags]
    enum StreamDataFlag : UInt32
      None  = 0x00
      Fin   = 0x01
      Early = 0x02 # 0-RTT data
    end

    @[Flags]
    enum StreamCloseFlag : UInt32
      None            = 0x00
      AppErrorCodeSet = 0x01
    end

    @[Flags]
    enum PathValidationFlag : UInt32
      None          = 0x00
      PreferredAddr = 0x01
      NewToken      = 0x02
    end

    @[Flags]
    enum WriteStreamFlag : UInt32
      None    = 0x00
      More    = 0x01
      Fin     = 0x02
      Padding = 0x04
    end

    @[Flags]
    enum WriteDatagramFlag : UInt32
      None    = 0x00
      More    = 0x01
      Padding = 0x02
    end

    @[Flags]
    enum DatagramFlag : UInt32
      None  = 0x00
      Early = 0x01 # 0-RTT datagram
    end

    @[Flags]
    enum QlogWriteFlag : UInt32
      None = 0x00
      Fin  = 0x01
    end

    enum PktType : Int32
      VersionNegotiation
      Initial
      Retry
      Handshake
      ZeroRTT # 0RTT
      OneRTT  # 1RTT
    end

    enum EncryptionLevel : Int32
      Initial
      Handshake
      OneRTT
      ZeroRTT
    end

    enum PathValidationResult : Int32
      Success
      Failure
      Aborted
    end

    enum ConnectionIdStatusType : Int32
      Activate
      Deactivate
    end

    enum CcErrType : Int32
      Transport
      Application
      VersionNegotiation
      IdleClose
      DropConn
      Retry
    end

    # Size constants
    NGTCP2_MAX_UDP_PAYLOAD_SIZE        =  1200
    NGTCP2_MAX_TX_UDP_PAYLOAD_SIZE     = 65527
    NGTCP2_MAX_PMTUD_UDP_PAYLOAD_SIZE  =  1452
    NGTCP2_MIN_STATELESS_RESET_RANDLEN =     5
    NGTCP2_PATH_CHALLENGE_DATALEN      =     8
    NGTCP2_HP_MASKLEN                  =     5
    NGTCP2_HP_SAMPLELEN                =    16
    NGTCP2_MIN_CIDLEN                  =     1
    NGTCP2_MIN_INITIAL_DCIDLEN         =     8

    struct RandCtx
      native_handle : Void*
    end

    struct Mem
      user_data : Void*
      malloc : Void*
      free : Void*
      calloc : Void*
      realloc : Void*
    end

    struct Info
      age : Int32
      version_num : Int32
      version_str : LibC::Char*
    end

    struct CID
      datalen : LibC::SizeT
      data : UInt8[NGTCP2_MAX_CIDLEN]
    end

    struct VersionCID
      version : UInt32
      dcid : UInt8*
      dcidlen : LibC::SizeT
      scid : UInt8*
      scidlen : LibC::SizeT
    end

    struct Addr
      addr : LibC::Sockaddr*
      addrlen : LibC::SocklenT
    end

    union SockaddrUnion
      sa : LibC::Sockaddr
      in : LibC::SockaddrIn
      in6 : LibC::SockaddrIn6
    end

    struct Path
      local : Addr
      remote : Addr
      user_data : Void*
    end

    struct PathStorage
      path : Path
      local_addrbuf : SockaddrUnion
      remote_addrbuf : SockaddrUnion
    end

    struct PreferredAddr
      cid : CID
      ipv4 : LibC::SockaddrIn
      ipv6 : LibC::SockaddrIn6
      ipv4_present : UInt8
      ipv6_present : UInt8
      stateless_reset_token : UInt8[NGTCP2_STATELESS_RESET_TOKENLEN]
    end

    struct VersionInfo
      chosen_version : UInt32
      available_versions : UInt8*
      available_versionslen : LibC::SizeT
    end

    struct Vec
      base : UInt8*
      len : LibC::SizeT
    end

    struct Settings
      qlog_write : QlogWrite
      cc_algo : CCAlgo
      initial_ts : UInt64
      initial_rtt : UInt64
      log_printf : Void*
      max_tx_udp_payload_size : LibC::SizeT
      token : UInt8*
      tokenlen : LibC::SizeT
      token_type : TokenType
      rand_ctx : RandCtx
      max_window : UInt64
      max_stream_window : UInt64
      ack_thresh : LibC::SizeT
      no_tx_udp_payload_size_shaping : UInt8
      handshake_timeout : UInt64
      preferred_versions : UInt32*
      preferred_versionslen : LibC::SizeT
      available_versions : UInt32*
      available_versionslen : LibC::SizeT
      original_version : UInt32
      no_pmtud : UInt8
      initial_pkt_num : UInt32
      pmtud_probes : UInt16*
      pmtud_probeslen : LibC::SizeT
      glitch_ratelim_burst : UInt64
      glitch_ratelim_rate : UInt64
      # NGTCP2_SETTINGS_V4 (ngtcp2 >= 1.23.0)
      log_write : Void*
      # NGTCP2_SETTINGS_V5 (ngtcp2 >= 1.26.0)
      write_stream_data_thresh : LibC::SizeT
    end

    alias Conn = Void

    struct Callbacks
      client_initial : Void*
      recv_client_initial : Void*
      recv_crypto_data : Void*
      handshake_completed : Void*
      recv_version_negotiation : Void*
      encrypt : Void*
      decrypt : Void*
      hp_mask : Void*
      recv_stream_data : Void*
      acked_stream_data_offset : Void*
      stream_open : Void*
      stream_close : Void*
      recv_stateless_reset : Void*
      recv_retry : Void*
      extend_max_local_streams_bidi : Void*
      extend_max_local_streams_uni : Void*
      rand : Void*
      get_new_connection_id : Void*
      remove_connection_id : Void*
      update_key : Void*
      path_validation : Void*
      select_preferred_addr : Void*
      stream_reset : Void*
      extend_max_remote_streams_bidi : Void*
      extend_max_remote_streams_uni : Void*
      extend_max_stream_data : Void*
      dcid_status : Void*
      handshake_confirmed : Void*
      recv_new_token : Void*
      delete_crypto_aead_ctx : Void*
      delete_crypto_cipher_ctx : Void*
      recv_datagram : Void*
      ack_datagram : Void*
      lost_datagram : Void*
      get_path_challenge_data : Void*
      stream_stop_sending : Void*
      version_negotiation : Void*
      recv_rx_key : Void*
      recv_tx_key : Void*
      tls_early_data_rejected : Void*
      begin_path_validation : Void*
    end

    struct TransportParams
      preferred_addr : PreferredAddr
      original_dcid : CID
      initial_scid : CID
      retry_scid : CID
      initial_max_stream_data_bidi_local : UInt64
      initial_max_stream_data_bidi_remote : UInt64
      initial_max_stream_data_uni : UInt64
      initial_max_data : UInt64
      initial_max_streams_bidi : UInt64
      initial_max_streams_uni : UInt64
      max_idle_timeout : UInt64
      max_udp_payload_size : UInt64
      active_connection_id_limit : UInt64
      ack_delay_exponent : UInt64
      max_ack_delay : UInt64
      max_datagram_frame_size : UInt64
      stateless_reset_token_present : UInt8
      disable_active_migration : UInt8
      original_dcid_present : UInt8
      initial_scid_present : UInt8
      retry_scid_present : UInt8
      preferred_addr_present : UInt8
      stateless_reset_token : UInt8[NGTCP2_STATELESS_RESET_TOKENLEN]
      grease_quic_bit : UInt8
      version_info : VersionInfo
      version_info_present : UInt8
    end

    struct PktHd
      dcid : CID
      scid : CID
      pkt_num : Int64
      token : UInt8*
      tokenlen : LibC::SizeT
      pkt_numlen : LibC::SizeT
      len : LibC::SizeT
      version : UInt32
      type : UInt8
      flags : UInt8
    end

    struct PktInfo
      ecn : UInt8
      _pad : UInt8[7] # NGTCP2_ALIGN(8)
    end

    struct PktStatelessReset
      stateless_reset_token : UInt8[NGTCP2_STATELESS_RESET_TOKENLEN]
      rand : UInt8*
      randlen : LibC::SizeT
    end

    struct ConnInfo
      latest_rtt : UInt64
      min_rtt : UInt64
      smoothed_rtt : UInt64
      rttvar : UInt64
      cwnd : UInt64
      ssthresh : UInt64
      bytes_in_flight : UInt64
      # NGTCP2_CONN_INFO_V2 fields (ngtcp2 >= 1.16.0)
      pkt_sent : UInt64
      bytes_sent : UInt64
      pkt_recv : UInt64
      bytes_recv : UInt64
      pkt_lost : UInt64
      bytes_lost : UInt64
      ping_recv : UInt64
      pkt_discarded : UInt64
    end

    struct CidToken
      seq : UInt64
      cid : CID
      ps : PathStorage
      token : UInt8[NGTCP2_STATELESS_RESET_TOKENLEN]
      token_present : UInt8
    end

    struct CryptoMd
      native_handle : Void*
    end

    struct CryptoAead
      native_handle : Void*
      max_overhead : LibC::SizeT
    end

    struct CryptoCipher
      native_handle : Void*
    end

    struct CryptoAeadCtx
      native_handle : Void*
    end

    struct CryptoCipherCtx
      native_handle : Void*
    end

    struct CryptoCtx
      aead : CryptoAead
      md : CryptoMd
      hp : CryptoCipher
      max_encryption : LibC::SizeT
      max_decryption_failure : LibC::SizeT
    end

    struct CcErr
      type : CcErrType
      error_code : UInt64
      frame_type : UInt64
      reason : UInt8*
      reasonlen : LibC::SizeT
    end

    fun ngtcp2_version(least_version : Int32) : Info*
    fun ngtcp2_cid_init(cid : CID*, data : UInt8*, datalen : LibC::SizeT)

    fun ngtcp2_addr_init(dest : Addr*, addr : LibC::Sockaddr*, addrlen : LibC::SocklenT) : Addr*
    fun ngtcp2_addr_copy_byte(dest : Addr*, addr : LibC::Sockaddr*, addrlen : LibC::SocklenT)

    fun ngtcp2_path_copy(dest : Path*, src : Path*)
    fun ngtcp2_path_storage_init(ps : PathStorage*, local_addr : LibC::Sockaddr*, local_addrlen : LibC::SocklenT, remote_addr : LibC::Sockaddr*, remote_addrlen : LibC::SocklenT, user_data : Void*)
    fun ngtcp2_path_storage_zero(ps : PathStorage*)

    fun ngtcp2_pkt_decode_version_cid(dest : VersionCID*, data : UInt8*, datalen : LibC::SizeT, short_dcidlen : LibC::SizeT) : Int32

    fun ngtcp2_settings_default_versioned(settings_version : Int32, settings : Settings*)
    fun ngtcp2_transport_params_default_versioned(version : Int32, params : TransportParams*)
    fun ngtcp2_mem_default : Mem*
    fun ngtcp2_conn_client_new_versioned(pconn : Pointer(Pointer(Conn)), dcid : CID*, scid : CID*, path : Path*, client_chosen_version : UInt32, callbacks_version : Int32, callbacks : Callbacks*, settings_version : Int32, settings : Settings*, transport_params_version : Int32, params : TransportParams*, mem : Mem*, user_data : Void*) : Int32
    fun ngtcp2_conn_server_new_versioned(pconn : Pointer(Pointer(Conn)), dcid : CID*, scid : CID*, path : Path*, client_chosen_version : UInt32, callbacks_version : Int32, callbacks : Callbacks*, settings_version : Int32, settings : Settings*, transport_params_version : Int32, params : TransportParams*, mem : Mem*, user_data : Void*) : Int32
    fun ngtcp2_conn_del(conn : Pointer(Conn))
    fun ngtcp2_conn_get_tls_native_handle(conn : Pointer(Conn)) : Void*
    fun ngtcp2_conn_set_tls_native_handle(conn : Pointer(Conn), tls_native_handle : Void*)
    fun ngtcp2_conn_read_pkt_versioned(conn : Pointer(Conn), path : Path*, pkt_info_version : Int32, pi : PktInfo*, pkt : UInt8*, pktlen : LibC::SizeT, ts : UInt64) : Int32
    fun ngtcp2_conn_write_pkt_versioned(conn : Pointer(Conn), path : Path*, pkt_info_version : Int32, pi : PktInfo*, dest : UInt8*, destlen : LibC::SizeT, ts : UInt64) : LibC::SSizeT
    fun ngtcp2_conn_writev_stream_versioned(conn : Pointer(Conn), path : Path*, pkt_info_version : Int32, pi : PktInfo*, dest : UInt8*, destlen : LibC::SizeT, pdatalen : LibC::SSizeT*, flags : UInt32, stream_id : Int64, datav : Vec*, datavcnt : LibC::SizeT, ts : UInt64) : LibC::SSizeT
    fun ngtcp2_conn_write_datagram_versioned(conn : Pointer(Conn), path : Path*, pkt_info_version : Int32, pi : PktInfo*, dest : UInt8*, destlen : LibC::SizeT, paccepted : Int32*, flags : UInt32, dgram_id : UInt64, data : UInt8*, datalen : LibC::SizeT, ts : UInt64) : LibC::SSizeT
    fun ngtcp2_conn_write_aggregate_pkt_versioned(conn : Pointer(Conn), path : Path*, pkt_info_version : Int32, pi : PktInfo*, buf : UInt8*, buflen : LibC::SizeT, pgsolen : LibC::SizeT*, write_pkt : WritePkt, ts : UInt64) : LibC::SSizeT
    fun ngtcp2_conn_write_aggregate_pkt2_versioned(conn : Pointer(Conn), path : Path*, pkt_info_version : Int32, pi : PktInfo*, buf : UInt8*, buflen : LibC::SizeT, pgsolen : LibC::SizeT*, write_pkt : WritePkt, num_pkts : LibC::SizeT, ts : UInt64) : LibC::SSizeT
    fun ngtcp2_conn_open_bidi_stream(conn : Pointer(Conn), pstream_id : Int64*, stream_user_data : Void*) : Int32
    fun ngtcp2_conn_open_uni_stream(conn : Pointer(Conn), pstream_id : Int64*, stream_user_data : Void*) : Int32
    fun ngtcp2_conn_extend_max_stream_offset(conn : Pointer(Conn), stream_id : Int64, datalen : UInt64) : Int32
    fun ngtcp2_conn_extend_max_offset(conn : Pointer(Conn), datalen : UInt64) : Int32
    fun ngtcp2_conn_set_stream_user_data(conn : Pointer(Conn), stream_id : Int64, stream_user_data : Void*) : Int32

    # Phase 4: Handshake Functions
    fun ngtcp2_conn_tls_handshake_completed(conn : Pointer(Conn)) : Int32
    fun ngtcp2_conn_get_handshake_completed(conn : Pointer(Conn)) : Int32

    # Phase 4: Key Installation Functions
    fun ngtcp2_conn_install_initial_key(conn : Pointer(Conn), rx_aead_ctx : CryptoAeadCtx*, rx_iv : UInt8*, rx_hp_ctx : CryptoCipherCtx*, tx_aead_ctx : CryptoAeadCtx*, tx_iv : UInt8*, tx_hp_ctx : CryptoCipherCtx*, ivlen : LibC::SizeT) : Int32
    fun ngtcp2_conn_install_vneg_initial_key(conn : Pointer(Conn), version : UInt32, rx_aead_ctx : CryptoAeadCtx*, rx_iv : UInt8*, rx_hp_ctx : CryptoCipherCtx*, tx_aead_ctx : CryptoAeadCtx*, tx_iv : UInt8*, tx_hp_ctx : CryptoCipherCtx*, ivlen : LibC::SizeT) : Int32
    fun ngtcp2_conn_install_rx_handshake_key(conn : Pointer(Conn), aead_ctx : CryptoAeadCtx*, iv : UInt8*, ivlen : LibC::SizeT, hp_ctx : CryptoCipherCtx*) : Int32
    fun ngtcp2_conn_install_tx_handshake_key(conn : Pointer(Conn), aead_ctx : CryptoAeadCtx*, iv : UInt8*, ivlen : LibC::SizeT, hp_ctx : CryptoCipherCtx*) : Int32
    fun ngtcp2_conn_install_0rtt_key(conn : Pointer(Conn), aead_ctx : CryptoAeadCtx*, iv : UInt8*, ivlen : LibC::SizeT, hp_ctx : CryptoCipherCtx*) : Int32
    fun ngtcp2_conn_install_rx_key(conn : Pointer(Conn), secret : UInt8*, secretlen : LibC::SizeT, aead_ctx : CryptoAeadCtx*, iv : UInt8*, ivlen : LibC::SizeT, hp_ctx : CryptoCipherCtx*) : Int32
    fun ngtcp2_conn_install_tx_key(conn : Pointer(Conn), secret : UInt8*, secretlen : LibC::SizeT, aead_ctx : CryptoAeadCtx*, iv : UInt8*, ivlen : LibC::SizeT, hp_ctx : CryptoCipherCtx*) : Int32
    fun ngtcp2_conn_initiate_key_update(conn : Pointer(Conn), ts : UInt64) : Int32

    # Phase 4: TLS Error/Alert Functions
    fun ngtcp2_conn_set_tls_error(conn : Pointer(Conn), liberr : Int32) : Void
    fun ngtcp2_conn_get_tls_error(conn : Pointer(Conn)) : Int32
    fun ngtcp2_conn_set_tls_alert(conn : Pointer(Conn), alert : UInt8) : Void
    fun ngtcp2_conn_get_tls_alert(conn : Pointer(Conn)) : UInt8

    # Phase 4: Timing Functions
    fun ngtcp2_conn_set_keep_alive_timeout(conn : Pointer(Conn), timeout : UInt64) : Void
    fun ngtcp2_conn_get_expiry(conn : Pointer(Conn)) : UInt64
    fun ngtcp2_conn_handle_expiry(conn : Pointer(Conn), ts : UInt64) : Int32
    fun ngtcp2_conn_get_pto(conn : Pointer(Conn)) : UInt64

    # Phase 5: Remote Transport Parameters
    fun ngtcp2_conn_decode_and_set_remote_transport_params(conn : Pointer(Conn), data : UInt8*, datalen : LibC::SizeT) : Int32
    fun ngtcp2_conn_get_remote_transport_params(conn : Pointer(Conn)) : TransportParams*

    # Phase 5: 0-RTT Transport Parameters
    fun ngtcp2_conn_encode_0rtt_transport_params(conn : Pointer(Conn), dest : UInt8*, destlen : LibC::SizeT) : LibC::SSizeT
    fun ngtcp2_conn_decode_and_set_0rtt_transport_params(conn : Pointer(Conn), data : UInt8*, datalen : LibC::SizeT) : Int32

    # Phase 5: Local Transport Parameters
    fun ngtcp2_conn_set_local_transport_params_versioned(conn : Pointer(Conn), version : Int32, params : TransportParams*) : Int32
    fun ngtcp2_conn_get_local_transport_params(conn : Pointer(Conn)) : TransportParams*
    fun ngtcp2_conn_encode_local_transport_params(conn : Pointer(Conn), dest : UInt8*, destlen : LibC::SizeT) : LibC::SSizeT

    # Phase 5: Standalone Encoding/Decoding
    fun ngtcp2_transport_params_encode_versioned(dest : UInt8*, destlen : LibC::SizeT, version : Int32, params : TransportParams*) : LibC::SSizeT
    fun ngtcp2_transport_params_decode_versioned(version : Int32, params : TransportParams*, data : UInt8*, datalen : LibC::SizeT) : Int32
    fun ngtcp2_transport_params_decode_new(pparams : TransportParams**, data : UInt8*, datalen : LibC::SizeT, mem : Mem*) : Int32
    fun ngtcp2_transport_params_del(params : TransportParams*, mem : Mem*) : Void

    # Phase 6: Stream Shutdown
    fun ngtcp2_conn_shutdown_stream(conn : Pointer(Conn), flags : UInt32, stream_id : Int64, app_error_code : UInt64) : Int32
    fun ngtcp2_conn_shutdown_stream_write(conn : Pointer(Conn), flags : UInt32, stream_id : Int64, app_error_code : UInt64) : Int32
    fun ngtcp2_conn_shutdown_stream_read(conn : Pointer(Conn), flags : UInt32, stream_id : Int64, app_error_code : UInt64) : Int32

    # Phase 6: Datagram Functions
    fun ngtcp2_conn_writev_datagram_versioned(conn : Pointer(Conn), path : Path*, version : Int32, pi : PktInfo*, dest : UInt8*, destlen : LibC::SizeT, paccepted : Int32*, flags : UInt32, dgram_id : UInt64, datav : Vec*, datavcnt : LibC::SizeT, ts : UInt64) : LibC::SSizeT

    # Phase 6: Stream User Data
    fun ngtcp2_conn_get_stream_user_data(conn : Pointer(Conn), stream_id : Int64) : Void*

    # Phase 7: Connection State Queries
    fun ngtcp2_conn_in_closing_period(conn : Pointer(Conn)) : Int32
    fun ngtcp2_conn_in_draining_period(conn : Pointer(Conn)) : Int32
    fun ngtcp2_conn_is_local_stream(conn : Pointer(Conn), stream_id : Int64) : Int32
    fun ngtcp2_conn_is_server(conn : Pointer(Conn)) : Int32
    fun ngtcp2_conn_after_retry(conn : Pointer(Conn)) : Int32

    # Phase 7: Stream Limit Extensions
    fun ngtcp2_conn_extend_max_streams_bidi(conn : Pointer(Conn), n : LibC::SizeT) : Void
    fun ngtcp2_conn_extend_max_streams_uni(conn : Pointer(Conn), n : LibC::SizeT) : Void

    # Phase 7: Connection ID Functions
    fun ngtcp2_conn_get_dcid(conn : Pointer(Conn)) : CID*
    fun ngtcp2_conn_get_client_initial_dcid(conn : Pointer(Conn)) : CID*
    fun ngtcp2_conn_get_scid(conn : Pointer(Conn), dest : CID*, destlen : LibC::SizeT) : LibC::SizeT
    fun ngtcp2_conn_get_active_dcid(conn : Pointer(Conn), dest : CidToken*, destlen : LibC::SizeT) : LibC::SizeT

    # Phase 7: Version Functions
    fun ngtcp2_conn_get_client_chosen_version(conn : Pointer(Conn)) : UInt32
    fun ngtcp2_conn_get_negotiated_version(conn : Pointer(Conn)) : UInt32

    # Phase 7: Early Data Functions
    fun ngtcp2_conn_tls_early_data_rejected(conn : Pointer(Conn)) : Int32
    fun ngtcp2_conn_get_tls_early_data_rejected(conn : Pointer(Conn)) : Int32

    # Phase 7: Connection Info
    fun ngtcp2_conn_get_conn_info_versioned(conn : Pointer(Conn), version : Int32, cinfo : ConnInfo*) : Void

    # Phase 8: Crypto Data Submission
    fun ngtcp2_conn_submit_crypto_data(conn : Pointer(Conn), encryption_level : EncryptionLevel, data : UInt8*, datalen : LibC::SizeT) : Int32
    fun ngtcp2_conn_submit_new_token(conn : Pointer(Conn), token : UInt8*, tokenlen : LibC::SizeT) : Int32

    # Phase 8: Crypto Context Functions
    fun ngtcp2_conn_set_initial_crypto_ctx(conn : Pointer(Conn), ctx : CryptoCtx*) : Void
    fun ngtcp2_conn_get_initial_crypto_ctx(conn : Pointer(Conn)) : CryptoCtx*
    fun ngtcp2_conn_set_crypto_ctx(conn : Pointer(Conn), ctx : CryptoCtx*) : Void
    fun ngtcp2_conn_get_crypto_ctx(conn : Pointer(Conn)) : CryptoCtx*
    fun ngtcp2_conn_set_0rtt_crypto_ctx(conn : Pointer(Conn), ctx : CryptoCtx*) : Void
    fun ngtcp2_conn_get_0rtt_crypto_ctx(conn : Pointer(Conn)) : CryptoCtx*
    fun ngtcp2_conn_set_retry_aead(conn : Pointer(Conn), aead : CryptoAead*, aead_ctx : CryptoAeadCtx*) : Void

    # Phase 9: Path Functions
    fun ngtcp2_conn_set_local_addr(conn : Pointer(Conn), addr : Addr*) : Void
    fun ngtcp2_conn_set_path_user_data(conn : Pointer(Conn), user_data : Void*) : Void
    fun ngtcp2_conn_get_path(conn : Pointer(Conn)) : Path*
    fun ngtcp2_conn_get_max_tx_udp_payload_size(conn : Pointer(Conn)) : LibC::SizeT
    fun ngtcp2_conn_get_path_max_tx_udp_payload_size(conn : Pointer(Conn)) : LibC::SizeT

    # Phase 9: Migration Functions
    fun ngtcp2_conn_initiate_immediate_migration(conn : Pointer(Conn), path : Path*, ts : UInt64) : Int32
    fun ngtcp2_conn_initiate_migration(conn : Pointer(Conn), path : Path*, ts : UInt64) : Int32

    # Phase 10: Flow Control Queries
    fun ngtcp2_conn_get_max_data_left(conn : Pointer(Conn)) : UInt64
    fun ngtcp2_conn_get_max_stream_data_left(conn : Pointer(Conn), stream_id : Int64) : UInt64
    fun ngtcp2_conn_get_streams_bidi_left(conn : Pointer(Conn)) : UInt64
    fun ngtcp2_conn_get_streams_uni_left(conn : Pointer(Conn)) : UInt64
    fun ngtcp2_conn_get_cwnd_left(conn : Pointer(Conn)) : LibC::SizeT

    # Phase 11: Connection Close Functions
    fun ngtcp2_conn_write_connection_close_versioned(conn : Pointer(Conn), path : Path*, version : Int32, pi : PktInfo*, dest : UInt8*, destlen : LibC::SizeT, ccerr : CcErr*, ts : UInt64) : LibC::SSizeT
    fun ngtcp2_conn_get_ccerr(conn : Pointer(Conn)) : CcErr*

    # Phase 11: CcErr Helper Functions
    fun ngtcp2_ccerr_default(ccerr : CcErr*) : Void
    fun ngtcp2_ccerr_set_transport_error(ccerr : CcErr*, error_code : UInt64, reason : UInt8*, reasonlen : LibC::SizeT) : Void
    fun ngtcp2_ccerr_set_liberr(ccerr : CcErr*, liberr : Int32, reason : UInt8*, reasonlen : LibC::SizeT) : Void
    fun ngtcp2_ccerr_set_tls_alert(ccerr : CcErr*, tls_alert : UInt8, reason : UInt8*, reasonlen : LibC::SizeT) : Void
    fun ngtcp2_ccerr_set_application_error(ccerr : CcErr*, error_code : UInt64, reason : UInt8*, reasonlen : LibC::SizeT) : Void

    # Phase 12: Error Functions
    fun ngtcp2_strerror(liberr : Int32) : LibC::Char*
    fun ngtcp2_err_is_fatal(liberr : Int32) : Int32
    fun ngtcp2_err_infer_quic_transport_error_code(liberr : Int32) : UInt64

    # Phase 12: Packet Functions
    fun ngtcp2_pkt_decode_hd_long(dest : PktHd*, pkt : UInt8*, pktlen : LibC::SizeT) : LibC::SSizeT
    fun ngtcp2_pkt_decode_hd_short(dest : PktHd*, pkt : UInt8*, pktlen : LibC::SizeT, dcidlen : LibC::SizeT) : LibC::SSizeT
    fun ngtcp2_pkt_write_stateless_reset(dest : UInt8*, destlen : LibC::SizeT, stateless_reset_token : UInt8*, rand : UInt8*, randlen : LibC::SizeT) : LibC::SSizeT
    fun ngtcp2_pkt_write_version_negotiation(dest : UInt8*, destlen : LibC::SizeT, unused_random : UInt8, dcid : UInt8*, dcidlen : LibC::SizeT, scid : UInt8*, scidlen : LibC::SizeT, sv : UInt32*, nsv : LibC::SizeT) : LibC::SSizeT
    fun ngtcp2_pkt_write_retry(dest : UInt8*, destlen : LibC::SizeT, version : UInt32, dcid : CID*, scid : CID*, odcid : CID*, token : UInt8*, tokenlen : LibC::SizeT, encrypt : Void*, aead : CryptoAead*, aead_ctx : CryptoAeadCtx*) : LibC::SSizeT
    fun ngtcp2_accept(dest : PktHd*, pkt : UInt8*, pktlen : LibC::SizeT) : Int32

    # Phase 12: Utility Functions
    fun ngtcp2_conn_update_pkt_tx_time(conn : Pointer(Conn), ts : UInt64) : Void
    fun ngtcp2_conn_get_send_quantum(conn : Pointer(Conn)) : LibC::SizeT
    fun ngtcp2_conn_get_stream_loss_count(conn : Pointer(Conn), stream_id : Int64) : LibC::SizeT
    fun ngtcp2_conn_get_timestamp(conn : Pointer(Conn)) : UInt64
    fun ngtcp2_cid_eq(cid : CID*, other : CID*) : Int32
    fun ngtcp2_path_eq(a : Path*, b : Path*) : Int32
    fun ngtcp2_is_bidi_stream(stream_id : Int64) : Int32
    fun ngtcp2_is_supported_version(version : UInt32) : Int32
    fun ngtcp2_is_reserved_version(version : UInt32) : Int32
    fun ngtcp2_select_version(preferred_versions : UInt32*, preferred_versionslen : LibC::SizeT, offered_versions : UInt32*, offered_versionslen : LibC::SizeT) : UInt32

    # Protocol constants not in the C library
    ALPN_H3                             = "\x02h3"
    TLSEXT_QUIC_TRANSPORT_PARAMETERS_V1 = 0x39_u16
  end

  # TLS alert description codes defined by RFC 8446.
  #
  # These are the raw 8-bit TLS alert values. In QUIC `CONNECTION_CLOSE` frames
  # (RFC 9001 Section 4.8), TLS alerts are encoded as `CRYPTO_ERROR` values
  # equal to `0x100 + alert`.
  #
  # ```
  # quic_crypto_error = 0x100_u64 + Ngtcp2::TLSAlert::NO_APPLICATION_PROTOCOL
  # ```
  module TLSAlert
    # TLS `unexpected_message` alert (`0x0A`; QUIC `CRYPTO_ERROR` `0x10A`).
    UNEXPECTED_MESSAGE = 10_u8
    # TLS `handshake_failure` alert (`0x28`; QUIC `CRYPTO_ERROR` `0x128`).
    HANDSHAKE_FAILURE = 40_u8
    # TLS `missing_extension` alert (`0x6D`; QUIC `CRYPTO_ERROR` `0x16D`).
    MISSING_EXTENSION = 109_u8
    # TLS `unsupported_extension` alert (`0x6E`; QUIC `CRYPTO_ERROR` `0x16E`).
    UNSUPPORTED_EXTENSION = 110_u8
    # TLS `no_application_protocol` alert (`0x78`; QUIC `CRYPTO_ERROR` `0x178`).
    NO_APPLICATION_PROTOCOL = 120_u8
  end
end
