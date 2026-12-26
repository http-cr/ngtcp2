require "socket"
require "./link"
require "../enums"

module Ngtcp2
  {% begin %}
    @[::Link(ldflags: {{ Link::NGTCP2 }})]
  {% end %}
  # :nodoc:
  #
  # Raw bindings to the parts of libngtcp2 this shard uses. Every function,
  # struct, callback type and constant is checked against the installed headers
  # by `spec/ngtcp2/abi_spec.cr`.
  lib LibNgtcp2
    MAX_CIDLEN                  =    20
    STATELESS_RESET_TOKENLEN    =    16
    MAX_UDP_PAYLOAD_SIZE        =  1200
    MAX_TX_UDP_PAYLOAD_SIZE     = 65527
    MIN_STATELESS_RESET_RANDLEN =     5
    MIN_INITIAL_DCIDLEN         =     8

    PROTO_VER_V1 = 0x00000001_u32
    PROTO_VER_V2 = 0x6b3343cf_u32

    SETTINGS_VERSION         = 5
    TRANSPORT_PARAMS_VERSION = {{ Link::RESET_STREAM_AT ? 2 : 1 }}
    CALLBACKS_VERSION        = 6
    PKT_INFO_VERSION         = 1
    CONN_INFO_VERSION        = 2

    WRITE_STREAM_FLAG_MORE      = 0x01_u32
    WRITE_STREAM_FLAG_FIN       = 0x02_u32
    WRITE_STREAM_FLAG_PADDING   = 0x04_u32
    WRITE_DATAGRAM_FLAG_MORE    = 0x01_u32
    WRITE_DATAGRAM_FLAG_PADDING = 0x02_u32

    STREAM_DATA_FLAG_FIN                     = 0x01_u32
    STREAM_DATA_FLAG_0RTT                    = 0x02_u32
    STREAM_CLOSE2_FLAG_RX_APP_ERROR_CODE_SET = 0x01_u32
    STREAM_CLOSE2_FLAG_TX_APP_ERROR_CODE_SET = 0x02_u32
    DATAGRAM_FLAG_0RTT                       = 0x01_u32
    PATH_VALIDATION_FLAG_PREFERRED_ADDR      = 0x01_u32
    PATH_VALIDATION_FLAG_NEW_TOKEN           = 0x02_u32
    QLOG_WRITE_FLAG_FIN                      = 0x01_u32

    type Conn = Void
    type Mem = Void

    alias ClientInitial = Conn*, Void* -> Int32
    alias RecvClientInitial = Conn*, CID*, Void* -> Int32
    alias RecvCryptoData = Conn*, EncryptionLevel, UInt64, UInt8*, LibC::SizeT, Void* -> Int32
    alias HandshakeCompleted = Conn*, Void* -> Int32
    alias RecvVersionNegotiation = Conn*, PktHd*, UInt32*, LibC::SizeT, Void* -> Int32
    alias Encrypt = UInt8*, CryptoAead*, CryptoAeadCtx*, UInt8*, LibC::SizeT, UInt8*, LibC::SizeT, UInt8*, LibC::SizeT -> Int32
    alias Decrypt = UInt8*, CryptoAead*, CryptoAeadCtx*, UInt8*, LibC::SizeT, UInt8*, LibC::SizeT, UInt8*, LibC::SizeT -> Int32
    alias HpMask = UInt8*, CryptoCipher*, CryptoCipherCtx*, UInt8* -> Int32
    alias RecvStreamData = Conn*, UInt32, Int64, UInt64, UInt8*, LibC::SizeT, Void*, Void* -> Int32
    alias AckedStreamDataOffset = Conn*, Int64, UInt64, UInt64, Void*, Void* -> Int32
    alias StreamOpen = Conn*, Int64, Void* -> Int32
    alias RecvRetry = Conn*, PktHd*, Void* -> Int32
    alias ExtendMaxStreams = Conn*, UInt64, Void* -> Int32
    alias Rand = UInt8*, LibC::SizeT, RandCtx* -> Void
    alias RemoveConnectionID = Conn*, CID*, Void* -> Int32
    alias UpdateKey = Conn*, UInt8*, UInt8*, CryptoAeadCtx*, UInt8*, CryptoAeadCtx*, UInt8*, UInt8*, UInt8*, LibC::SizeT, Void* -> Int32
    alias PathValidation = Conn*, UInt32, Path*, Path*, PathValidationResult, Void* -> Int32
    alias SelectPreferredAddr = Conn*, Path*, PreferredAddr*, Void* -> Int32
    alias StreamReset = Conn*, Int64, UInt64, UInt64, Void*, Void* -> Int32
    alias ExtendMaxStreamData = Conn*, Int64, UInt64, Void*, Void* -> Int32
    alias HandshakeConfirmed = Conn*, Void* -> Int32
    alias RecvNewToken = Conn*, UInt8*, LibC::SizeT, Void* -> Int32
    alias DeleteCryptoAeadCtx = Conn*, CryptoAeadCtx*, Void* -> Void
    alias DeleteCryptoCipherCtx = Conn*, CryptoCipherCtx*, Void* -> Void
    alias RecvDatagram = Conn*, UInt32, UInt8*, LibC::SizeT, Void* -> Int32
    alias AckDatagram = Conn*, UInt64, Void* -> Int32
    alias LostDatagram = Conn*, UInt64, Void* -> Int32
    alias VersionNegotiation = Conn*, UInt32, CID*, Void* -> Int32
    alias RecvKey = Conn*, EncryptionLevel, Void* -> Int32
    alias TLSEarlyDataRejected = Conn*, Void* -> Int32
    alias BeginPathValidation = Conn*, UInt32, Path*, Path*, Void* -> Int32
    alias RecvStatelessReset2 = Conn*, PktStatelessReset2*, Void* -> Int32
    alias GetNewConnectionID2 = Conn*, CID*, ResetToken*, LibC::SizeT, Void* -> Int32
    alias ConnectionIDStatus2 = Conn*, ConnectionIDStatus, UInt64, CID*, ResetToken*, Void* -> Int32
    alias GetPathChallengeData2 = Conn*, PathChallengeData*, Void* -> Int32
    alias RecvStopSending = Conn*, Int64, UInt64, Void*, Void* -> Int32
    alias StreamClose2 = Conn*, UInt32, Int64, UInt64, UInt64, Void*, Void* -> Int32
    alias ExtendMaxData = Conn*, UInt64, Void* -> Int32
    alias QlogWrite = Void*, UInt32, Void*, LibC::SizeT -> Void
    alias LogWrite = Void*, LibC::Char*, LibC::SizeT -> Void

    struct Info
      age : Int32
      version_num : Int32
      version_str : LibC::Char*
    end

    struct RandCtx
      native_handle : Void*
    end

    struct CID
      datalen : LibC::SizeT
      data : UInt8[MAX_CIDLEN]
    end

    struct ResetToken
      data : UInt8[STATELESS_RESET_TOKENLEN]
    end

    struct PathChallengeData
      data : UInt8[8]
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
      stateless_reset_token : UInt8[STATELESS_RESET_TOKENLEN]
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
      cc_algo : CongestionControl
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
      log_write : LogWrite
      write_stream_data_thresh : LibC::SizeT
    end

    struct Callbacks
      client_initial : ClientInitial
      recv_client_initial : RecvClientInitial
      recv_crypto_data : RecvCryptoData
      handshake_completed : HandshakeCompleted
      recv_version_negotiation : RecvVersionNegotiation
      encrypt : Encrypt
      decrypt : Decrypt
      hp_mask : HpMask
      recv_stream_data : RecvStreamData
      acked_stream_data_offset : AckedStreamDataOffset
      stream_open : StreamOpen
      stream_close : Void*
      recv_stateless_reset : Void*
      recv_retry : RecvRetry
      extend_max_local_streams_bidi : ExtendMaxStreams
      extend_max_local_streams_uni : ExtendMaxStreams
      rand : Rand
      get_new_connection_id : Void*
      remove_connection_id : RemoveConnectionID
      update_key : UpdateKey
      path_validation : PathValidation
      select_preferred_addr : SelectPreferredAddr
      stream_reset : StreamReset
      extend_max_remote_streams_bidi : ExtendMaxStreams
      extend_max_remote_streams_uni : ExtendMaxStreams
      extend_max_stream_data : ExtendMaxStreamData
      dcid_status : Void*
      handshake_confirmed : HandshakeConfirmed
      recv_new_token : RecvNewToken
      delete_crypto_aead_ctx : DeleteCryptoAeadCtx
      delete_crypto_cipher_ctx : DeleteCryptoCipherCtx
      recv_datagram : RecvDatagram
      ack_datagram : AckDatagram
      lost_datagram : LostDatagram
      get_path_challenge_data : Void*
      stream_stop_sending : Void*
      version_negotiation : VersionNegotiation
      recv_rx_key : RecvKey
      recv_tx_key : RecvKey
      tls_early_data_rejected : TLSEarlyDataRejected
      begin_path_validation : BeginPathValidation
      recv_stateless_reset2 : RecvStatelessReset2
      get_new_connection_id2 : GetNewConnectionID2
      dcid_status2 : ConnectionIDStatus2
      get_path_challenge_data2 : GetPathChallengeData2
      recv_stop_sending : RecvStopSending
      stream_close2 : StreamClose2
      extend_max_data : ExtendMaxData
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
      stateless_reset_token : UInt8[STATELESS_RESET_TOKENLEN]
      grease_quic_bit : UInt8
      version_info : VersionInfo
      version_info_present : UInt8
      # Padding in version 1.
      reset_stream_at : UInt8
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

    # A struct with `NGTCP2_ALIGN(8)` in the header.
    union PktInfo
      ecn : ECN
      alignment : UInt64
    end

    struct PktStatelessReset2
      token : ResetToken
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
      pkt_sent : UInt64
      bytes_sent : UInt64
      pkt_recv : UInt64
      bytes_recv : UInt64
      pkt_lost : UInt64
      bytes_lost : UInt64
      ping_recv : UInt64
      pkt_discarded : UInt64
    end

    struct CidToken2
      seq : UInt64
      cid : CID
      ps : PathStorage
      token : ResetToken
      token_present : UInt8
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

    struct CcErr
      type : CloseType
      error_code : UInt64
      frame_type : UInt64
      reason : UInt8*
      reasonlen : LibC::SizeT
    end

    fun version = ngtcp2_version(least_version : Int32) : Info*
    fun strerror = ngtcp2_strerror(liberr : Int32) : LibC::Char*
    fun err_is_fatal = ngtcp2_err_is_fatal(liberr : Int32) : Int32
    fun is_supported_version = ngtcp2_is_supported_version(version : UInt32) : Int32
    fun is_reserved_version = ngtcp2_is_reserved_version(version : UInt32) : Int32

    fun path_storage_zero = ngtcp2_path_storage_zero(ps : PathStorage*)
    fun path_storage_init = ngtcp2_path_storage_init(ps : PathStorage*, local_addr : LibC::Sockaddr*, local_addrlen : LibC::SocklenT, remote_addr : LibC::Sockaddr*, remote_addrlen : LibC::SocklenT, user_data : Void*)
    fun path_copy = ngtcp2_path_copy(dest : Path*, src : Path*)
    fun path_eq = ngtcp2_path_eq(a : Path*, b : Path*) : Int32

    fun pkt_decode_version_cid = ngtcp2_pkt_decode_version_cid(dest : VersionCID*, data : UInt8*, datalen : LibC::SizeT, short_dcidlen : LibC::SizeT) : Int32
    fun pkt_decode_hd_long = ngtcp2_pkt_decode_hd_long(dest : PktHd*, pkt : UInt8*, pktlen : LibC::SizeT) : LibC::SSizeT
    fun pkt_decode_hd_short = ngtcp2_pkt_decode_hd_short(dest : PktHd*, pkt : UInt8*, pktlen : LibC::SizeT, dcidlen : LibC::SizeT) : LibC::SSizeT
    fun pkt_write_stateless_reset2 = ngtcp2_pkt_write_stateless_reset2(dest : UInt8*, destlen : LibC::SizeT, token : ResetToken*, rand : UInt8*, randlen : LibC::SizeT) : LibC::SSizeT
    fun pkt_write_version_negotiation = ngtcp2_pkt_write_version_negotiation(dest : UInt8*, destlen : LibC::SizeT, unused_random : UInt8, dcid : UInt8*, dcidlen : LibC::SizeT, scid : UInt8*, scidlen : LibC::SizeT, sv : UInt32*, nsv : LibC::SizeT) : LibC::SSizeT
    fun accept = ngtcp2_accept(dest : PktHd*, pkt : UInt8*, pktlen : LibC::SizeT) : Int32

    fun settings_default = ngtcp2_settings_default_versioned(settings_version : Int32, settings : Settings*)
    fun transport_params_default = ngtcp2_transport_params_default_versioned(transport_params_version : Int32, params : TransportParams*)

    fun conn_client_new = ngtcp2_conn_client_new_versioned(pconn : Conn**, dcid : CID*, scid : CID*, path : Path*, client_chosen_version : UInt32, callbacks_version : Int32, callbacks : Callbacks*, settings_version : Int32, settings : Settings*, transport_params_version : Int32, params : TransportParams*, mem : Mem*, user_data : Void*) : Int32
    fun conn_server_new = ngtcp2_conn_server_new_versioned(pconn : Conn**, dcid : CID*, scid : CID*, path : Path*, client_chosen_version : UInt32, callbacks_version : Int32, callbacks : Callbacks*, settings_version : Int32, settings : Settings*, transport_params_version : Int32, params : TransportParams*, mem : Mem*, user_data : Void*) : Int32
    fun conn_del = ngtcp2_conn_del(conn : Conn*)
    fun conn_set_tls_native_handle = ngtcp2_conn_set_tls_native_handle(conn : Conn*, tls_native_handle : Void*)
    fun conn_set_tls_alert = ngtcp2_conn_set_tls_alert(conn : Conn*, alert : UInt8)
    fun conn_get_tls_alert = ngtcp2_conn_get_tls_alert2(conn : Conn*) : UInt8

    fun conn_read_pkt = ngtcp2_conn_read_pkt_versioned(conn : Conn*, path : Path*, pkt_info_version : Int32, pi : PktInfo*, pkt : UInt8*, pktlen : LibC::SizeT, ts : UInt64) : Int32
    fun conn_writev_stream = ngtcp2_conn_writev_stream_versioned(conn : Conn*, path : Path*, pkt_info_version : Int32, pi : PktInfo*, dest : UInt8*, destlen : LibC::SizeT, pdatalen : LibC::SSizeT*, flags : UInt32, stream_id : Int64, datav : Vec*, datavcnt : LibC::SizeT, ts : UInt64) : LibC::SSizeT
    fun conn_writev_datagram = ngtcp2_conn_writev_datagram_versioned(conn : Conn*, path : Path*, pkt_info_version : Int32, pi : PktInfo*, dest : UInt8*, destlen : LibC::SizeT, paccepted : Int32*, flags : UInt32, dgram_id : UInt64, datav : Vec*, datavcnt : LibC::SizeT, ts : UInt64) : LibC::SSizeT
    fun conn_write_connection_close = ngtcp2_conn_write_connection_close_versioned(conn : Conn*, path : Path*, pkt_info_version : Int32, pi : PktInfo*, dest : UInt8*, destlen : LibC::SizeT, ccerr : CcErr*, ts : UInt64) : LibC::SSizeT
    fun conn_get_ccerr = ngtcp2_conn_get_ccerr2(conn : Conn*) : CcErr*
    fun conn_update_pkt_tx_time = ngtcp2_conn_update_pkt_tx_time(conn : Conn*, ts : UInt64)
    fun conn_get_send_quantum = ngtcp2_conn_get_send_quantum2(conn : Conn*) : LibC::SizeT

    fun conn_get_expiry = ngtcp2_conn_get_expiry2(conn : Conn*) : UInt64
    fun conn_handle_expiry = ngtcp2_conn_handle_expiry(conn : Conn*, ts : UInt64) : Int32
    fun conn_get_pto = ngtcp2_conn_get_pto2(conn : Conn*) : UInt64
    fun conn_set_keep_alive_timeout = ngtcp2_conn_set_keep_alive_timeout(conn : Conn*, timeout : UInt64)

    fun conn_get_handshake_completed = ngtcp2_conn_get_handshake_completed2(conn : Conn*) : Int32
    fun conn_in_closing_period = ngtcp2_conn_in_closing_period2(conn : Conn*) : Int32
    fun conn_in_draining_period = ngtcp2_conn_in_draining_period2(conn : Conn*) : Int32
    fun conn_after_retry = ngtcp2_conn_after_retry2(conn : Conn*) : Int32
    fun conn_get_negotiated_version = ngtcp2_conn_get_negotiated_version2(conn : Conn*) : UInt32
    fun conn_get_client_chosen_version = ngtcp2_conn_get_client_chosen_version2(conn : Conn*) : UInt32
    fun conn_get_conn_info = ngtcp2_conn_get_conn_info2_versioned(conn : Conn*, conn_info_version : Int32, cinfo : ConnInfo*)
    fun conn_get_remote_transport_params = ngtcp2_conn_get_remote_transport_params2(conn : Conn*) : TransportParams*
    fun conn_get_local_transport_params = ngtcp2_conn_get_local_transport_params2(conn : Conn*) : TransportParams*

    fun conn_encode_0rtt_transport_params = ngtcp2_conn_encode_0rtt_transport_params2(conn : Conn*, dest : UInt8*, destlen : LibC::SizeT) : LibC::SSizeT
    fun conn_decode_and_set_0rtt_transport_params = ngtcp2_conn_decode_and_set_0rtt_transport_params(conn : Conn*, data : UInt8*, datalen : LibC::SizeT) : Int32
    fun conn_tls_early_data_rejected = ngtcp2_conn_tls_early_data_rejected(conn : Conn*) : Int32
    fun conn_submit_new_token = ngtcp2_conn_submit_new_token(conn : Conn*, token : UInt8*, tokenlen : LibC::SizeT) : Int32
    fun conn_initiate_key_update = ngtcp2_conn_initiate_key_update(conn : Conn*, ts : UInt64) : Int32

    fun conn_open_bidi_stream = ngtcp2_conn_open_bidi_stream(conn : Conn*, pstream_id : Int64*, stream_user_data : Void*) : Int32
    fun conn_open_uni_stream = ngtcp2_conn_open_uni_stream(conn : Conn*, pstream_id : Int64*, stream_user_data : Void*) : Int32
    fun conn_shutdown_stream = ngtcp2_conn_shutdown_stream(conn : Conn*, flags : UInt32, stream_id : Int64, app_error_code : UInt64) : Int32
    fun conn_shutdown_stream_write = ngtcp2_conn_shutdown_stream_write(conn : Conn*, flags : UInt32, stream_id : Int64, app_error_code : UInt64) : Int32
    fun conn_shutdown_stream_write_at = ngtcp2_conn_shutdown_stream_write_at(conn : Conn*, flags : UInt32, stream_id : Int64, app_error_code : UInt64, reliable_size : UInt64) : Int32
    fun conn_shutdown_stream_read = ngtcp2_conn_shutdown_stream_read(conn : Conn*, flags : UInt32, stream_id : Int64, app_error_code : UInt64) : Int32
    fun conn_is_local_stream = ngtcp2_conn_is_local_stream2(conn : Conn*, stream_id : Int64) : Int32
    fun conn_extend_max_stream_offset = ngtcp2_conn_extend_max_stream_offset(conn : Conn*, stream_id : Int64, datalen : UInt64) : Int32
    fun conn_extend_max_offset = ngtcp2_conn_extend_max_offset(conn : Conn*, datalen : UInt64)
    fun conn_extend_max_streams_bidi = ngtcp2_conn_extend_max_streams_bidi(conn : Conn*, n : LibC::SizeT)
    fun conn_extend_max_streams_uni = ngtcp2_conn_extend_max_streams_uni(conn : Conn*, n : LibC::SizeT)
    fun conn_get_max_data_left = ngtcp2_conn_get_max_data_left2(conn : Conn*) : UInt64
    fun conn_get_max_stream_data_left = ngtcp2_conn_get_max_stream_data_left2(conn : Conn*, stream_id : Int64) : UInt64
    fun conn_get_streams_bidi_left = ngtcp2_conn_get_streams_bidi_left2(conn : Conn*) : UInt64
    fun conn_get_streams_uni_left = ngtcp2_conn_get_streams_uni_left2(conn : Conn*) : UInt64
    fun conn_get_cwnd_left = ngtcp2_conn_get_cwnd_left2(conn : Conn*) : UInt64

    fun conn_get_dcid = ngtcp2_conn_get_dcid2(conn : Conn*) : CID*
    fun conn_get_client_initial_dcid = ngtcp2_conn_get_client_initial_dcid2(conn : Conn*) : CID*
    fun conn_get_scid = ngtcp2_conn_get_scid2(conn : Conn*, dest : CID*) : LibC::SizeT
    # Its successor came with 1.27.
    fun conn_get_active_dcid = ngtcp2_conn_get_active_dcid3(conn : Conn*, dest : CidToken2*) : LibC::SizeT
    fun conn_get_stream_rx_last_offset = ngtcp2_conn_get_stream_rx_last_offset(conn : Conn*, stream_id : Int64) : UInt64
    fun conn_get_stream_loss_count = ngtcp2_conn_get_stream_loss_count2(conn : Conn*, stream_id : Int64) : LibC::SizeT

    fun conn_set_local_addr = ngtcp2_conn_set_local_addr(conn : Conn*, addr : Addr*)
    fun conn_get_path = ngtcp2_conn_get_path2(conn : Conn*) : Path*
    fun conn_get_max_tx_udp_payload_size = ngtcp2_conn_get_max_tx_udp_payload_size2(conn : Conn*) : LibC::SizeT
    fun conn_get_path_max_tx_udp_payload_size = ngtcp2_conn_get_path_max_tx_udp_payload_size2(conn : Conn*) : LibC::SizeT
    fun conn_initiate_migration = ngtcp2_conn_initiate_migration(conn : Conn*, path : Path*, ts : UInt64) : Int32
    fun conn_initiate_immediate_migration = ngtcp2_conn_initiate_immediate_migration(conn : Conn*, path : Path*, ts : UInt64) : Int32

    fun err_infer_quic_transport_error_code = ngtcp2_err_infer_quic_transport_error_code(liberr : Int32) : UInt64
  end
end
