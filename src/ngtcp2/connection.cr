require "./connection/native_ref"
require "./connection/native_handle"
require "./connection/send_queue"
require "./connection/trampolines"

module Ngtcp2
  # One side of a QUIC connection.
  #
  # The connection never touches a socket. Its owner
  #
  # * passes every received datagram to `#read_packet`,
  # * then, and whenever there is something to send, writes packets with
  #   `#write_stream` and `#write_packet` until `WriteResult#packet?` is false,
  # * calls `#handle_expiry` when `#expiry` has passed, and then writes packets,
  # * sends the packet from `#write_close` when done, or when one of these raised
  #   and `CloseInfo.for` says so, and calls `#destroy`.
  #
  # Events are reported through `Callbacks`. All times are in nanoseconds, from
  # `Ngtcp2.timestamp`; a time before one already seen counts as the latter.
  #
  # ```
  # callbacks = Ngtcp2::Callbacks.new
  # callbacks.on_stream_data { |_, _, data| STDOUT.write(data) }
  #
  # params = Ngtcp2::TransportParams.new
  # params.initial_max_data = 1_048_576
  # params.initial_max_stream_data_bidi_local = 262_144
  #
  # socket = UDPSocket.new
  # socket.connect("127.0.0.1", 4433)
  #
  # connection = Ngtcp2::Connection.client(
  #   tls: Ngtcp2::ClientTLS.new(alpn: {"h3"}),
  #   server_name: "example.com",
  #   path: Ngtcp2::Path.new(socket.local_address, socket.remote_address),
  #   callbacks: callbacks,
  #   transport_params: params)
  #
  # buffer = Bytes.new(1452)
  # while (result = connection.write_packet(buffer)).packet?
  #   socket.send(buffer[0, result.size])
  # end
  # ```
  #
  # A connection must be used by one fiber at a time: guard it with a lock if
  # several share it. Different connections are independent, and can be used in
  # parallel even if they share `TLS`, `Callbacks`, `Settings` and so on.
  #
  # A connection that is garbage collected is freed, but only `#destroy` does so
  # at a known time. After it every method raises `DestroyedError`, except
  # `#destroy`, `#destroyed?`, `#stateless_reset?` and `#local_close`.
  class Connection
    # The longest token that `.client` accepts, and `Callbacks#on_new_token`
    # reports. It has to fit into the first packet, with the TLS handshake.
    MAX_TOKEN_SIZE = 512

    getter? server : Bool
    # :nodoc:
    getter tls : TLS
    # :nodoc:
    getter callbacks : Callbacks

    # Whether the peer ended the connection with a stateless reset.
    getter? stateless_reset = false
    # :nodoc:
    setter stateless_reset

    @server_name : String?
    @native : NativeHandle
    @reset_secret : TokenSecret?
    @send_queues = {} of Int64 => SendQueue
    @last_timestamp : UInt64
    # How many calls into C are on the stack.
    @depth = 0
    @destroy_requested = false
    # What to raise when the current call into C returns.
    @failure : Exception?
    # The buffer of an incomplete packet, after `WriteStatus::More`.
    @coalescing : Bytes?
    @packet_info = LibNgtcp2::PktInfo.new
    @packet_path = LibNgtcp2::PathStorage.new
    @send_path : Path
    @early_data_offered = false
    @client_hello_seen = false
    @client_hello_name : String?
    @matched_host : OpenSSL::SSL::Context::Server?
    # See `ServerTLS#choose_host`.
    protected setter session_context = Bytes.empty

    # Creates the client side of a connection. The first call of `#write_packet`
    # or `#write_stream` starts the handshake.
    #
    # *server_name* is the DNS name or IP address of the server. It is verified
    # against the certificate, and required for this unless *tls* does not verify
    # certificates or has its own verifier.
    #
    # *ticket* resumes an earlier session. With *early_data*, streams can be
    # opened and written before the handshake, if the ticket allows it: see
    # `#early_data_status`. *token* is from `Callbacks#on_new_token`.
    #
    # *scid* is the connection ID the server will send to. It can be empty if the
    # path is used for one connection only.
    #
    # Raises `ArgumentError` if the arguments do not fit together.
    def self.client(*, tls : ClientTLS, server_name : String?, path : Path, callbacks : Callbacks = Callbacks.new,
                    settings : Settings = Settings.new, transport_params : TransportParams = TransportParams.new,
                    version : UInt32 = QUIC_V1, scid : ConnectionID = ConnectionID.random, dcid : ConnectionID = ConnectionID.random,
                    ticket : SessionTicket? = nil, early_data : Bool = false, token : Bytes = Bytes.empty,
                    timestamp : UInt64 = Ngtcp2.timestamp) : self
      check_versions(version, settings)
      check_client(dcid, transport_params, token)

      name = tls.normalize(server_name).as(String?)
      connection = new(tls, false, name, path, callbacks, nil, timestamp)
      connection.setup do |native|
        tls.configure(native.ssl, name)
        tls.resume(native.ssl, ticket, name, version) if ticket

        params = transport_params.to_native
        connection.create(dcid, scid, version, settings.to_native, params, token, TokenType::Unknown)
        connection.offer_early_data(ticket) if ticket && early_data && ticket.early_data?
      end
      connection
    end

    # Creates the server side of a connection for the Initial packet with
    # *header*, which `Packet.accept` returned. The packet itself has to be passed
    # to `#read_packet` next.
    #
    # The client sends to *header*'s destination connection ID at first, and to
    # *scid* and other connection IDs (`#source_connection_ids`) later.
    #
    # If the client's address was validated with a Retry packet,
    # *retry_original_dcid* must be the connection ID that
    # `TokenSecret#verify_retry_token` returned. If it was validated with
    # `TokenSecret#verify_address_token`, set *address_validated*. Either way the
    # server may then send more than three times what it received.
    #
    # *reset_secret* derives the stateless reset tokens of the connection IDs.
    #
    # Raises `ArgumentError` if the arguments do not fit together.
    def self.server(*, tls : ServerTLS, header : PacketHeader, path : Path, callbacks : Callbacks = Callbacks.new,
                    settings : Settings = Settings.new, transport_params : TransportParams = TransportParams.new,
                    scid : ConnectionID = ConnectionID.random, retry_original_dcid : ConnectionID? = nil,
                    address_validated : Bool = false, reset_secret : TokenSecret? = nil,
                    timestamp : UInt64 = Ngtcp2.timestamp) : self
      check_server(header, scid, transport_params)
      token_type = retry_original_dcid ? TokenType::Retry : address_validated ? TokenType::NewToken : TokenType::Unknown
      if !token_type.unknown? && header.token.empty?
        raise ArgumentError.new("Only a token in the header can validate the client's address")
      end

      connection = new(tls, true, nil, path, callbacks, reset_secret, timestamp)
      connection.setup do |native|
        connection.session_context = tls.configure(native.ssl, transport_params, header.version)

        params = transport_params.to_native
        params.original_dcid = (retry_original_dcid || header.dcid).to_native
        params.original_dcid_present = 1
        if retry_original_dcid
          params.retry_scid = header.dcid.to_native
          params.retry_scid_present = 1
        end
        connection.add_reset_token(pointerof(params), scid)
        token = token_type.unknown? ? Bytes.empty : header.token
        connection.create(header.scid, scid, header.version, settings.to_native, params, token, token_type)
      end
      connection
    end

    private def self.check_versions(version, settings) : Nil
      return if Ngtcp2.reserved_version?(version)
      unless Ngtcp2.supported_version?(version)
        raise ArgumentError.new("Unsupported version: 0x#{version.to_s(16)}")
      end
      {settings.preferred_versions, settings.available_versions}.each do |versions|
        unless versions.empty? || version.in?(versions)
          raise ArgumentError.new("Preferred and available versions must include the version of the connection")
        end
      end
    end

    private def self.check_client(dcid, transport_params, token) : Nil
      if dcid.size < LibNgtcp2::MIN_INITIAL_DCIDLEN
        raise ArgumentError.new("The initial destination connection ID needs at least 8 bytes")
      end
      if transport_params.stateless_reset_token || transport_params.preferred_address
        raise ArgumentError.new("Clients cannot send a stateless reset token or a preferred address")
      end
      raise ArgumentError.new("Token too long: #{token.size} bytes") if token.size > MAX_TOKEN_SIZE
    end

    private def self.check_server(header, scid, transport_params) : Nil
      unless header.type.initial? && Ngtcp2.supported_version?(header.version)
        raise ArgumentError.new("Not an Initial packet of a supported version")
      end
      if scid.empty? && transport_params.preferred_address
        raise ArgumentError.new("A preferred address requires a source connection ID")
      end
    end

    # Derives the reset token of the first connection ID, unless there is one.
    protected def add_reset_token(params : LibNgtcp2::TransportParams*, scid : ConnectionID) : Nil
      return if scid.empty? || params.value.stateless_reset_token_present != 0
      return unless secret = @reset_secret
      params.value.stateless_reset_token = secret.stateless_reset_token(scid).to_static_array
      params.value.stateless_reset_token_present = 1
    end

    protected def initialize(@tls, @server, @server_name, path, @callbacks, @reset_secret, timestamp)
      @send_path = path
      @last_timestamp = timestamp
      @native = NativeHandle.new(@tls)
      @native.owner = self
      LibNgtcp2.path_storage_zero(pointerof(@packet_path))
    end

    protected def setup(& : NativeHandle ->) : Nil
      yield @native
    rescue ex
      release unless @native.released?
      raise ex
    end

    # Creates the `ngtcp2_conn`, which is all that differs between the sides.
    protected def create(dcid, scid, version, settings, params, token, token_type) : Nil
      callbacks = Trampolines.for(@callbacks)
      user_data = @native.ref.as(Void*)
      settings.initial_ts = @last_timestamp
      settings.rand_ctx.native_handle = user_data
      settings.token = token.to_unsafe unless token.empty?
      settings.tokenlen = token.size
      settings.token_type = token_type
      settings.qlog_write = ->Trampolines.qlog_write(Void*, UInt32, Void*, LibC::SizeT) if @callbacks.qlog
      settings.log_write = ->Trampolines.log_write(Void*, UInt8*, LibC::SizeT) if @callbacks.log

      conn = Pointer(LibNgtcp2::Conn).null
      dcid_native, scid_native = dcid.to_native, scid.to_native
      constructor = server? ? ->LibNgtcp2.conn_server_new : ->LibNgtcp2.conn_client_new
      status = 0
      # `ngtcp2_conn_*_new` can invoke `qlog_write` before `conn` is assigned.
      @depth += 1
      begin
        status = constructor.call(pointerof(conn), pointerof(dcid_native), pointerof(scid_native), @send_path.to_unsafe, version,
          LibNgtcp2::CALLBACKS_VERSION, pointerof(callbacks), LibNgtcp2::SETTINGS_VERSION, pointerof(settings),
          LibNgtcp2::TRANSPORT_PARAMS_VERSION, pointerof(params), Pointer(LibNgtcp2::Mem).null, user_data)
        @native.conn = conn unless conn.null?
      ensure
        @depth -= 1
        release if @depth == 0 && @destroy_requested
      end
      raise_failure
      raise LibraryError.for(status) unless status == 0
    end

    protected def offer_early_data(ticket : SessionTicket) : Nil
      return if destroyed?
      params = ticket.transport_params
      unless LibNgtcp2.conn_decode_and_set_0rtt_transport_params(@native.conn, params, params.size) == 0
        raise ArgumentError.new("Invalid transport parameters in session ticket")
      end
      unless LibOpenSSLExt.set_quic_tls_early_data_enabled(@native.ssl, 1) == 1
        TLS.openssl_error("Enabling early data failed")
      end
      @early_data_offered = true
    end

    # Frees the connection without telling the peer; see `#write_close` for that.
    # Can be called repeatedly, and from inside callbacks.
    def destroy : Nil
      return if destroyed?
      if @depth > 0
        @destroy_requested = true
      else
        release
        raise_failure
      end
    end

    def destroyed? : Bool
      @destroy_requested || @native.released?
    end

    private def release : Nil
      # Ending a qlog trace calls back.
      @destroy_requested = false
      @depth += 1
      @native.release
      @depth -= 1
      @send_queues.clear
      @coalescing = nil
    end

    def inspect(io : IO) : Nil
      io << "#<Ngtcp2::Connection " << (server? ? "server" : "client") << ' ' << @send_path
      io << " destroyed" if destroyed?
      io << '>'
    end

    # :nodoc:
    #
    # Runs a callback of the connection that *user_data* belongs to, and returns
    # what a callback has to. Nothing may be raised through C.
    def self.dispatch(user_data : Void*, & : Connection ->) : Int32
      owner = user_data.as(NativeRef*).value.owner
      return 0 if owner.null?
      connection = owner.as(Connection)
      connection.run_callback { yield connection }
    end

    # :nodoc:
    def run_callback(&) : Int32
      return ErrorCode::CallbackFailure.value if @failure || @destroy_requested
      begin
        yield
      rescue ex
        @failure ||= ex.is_a?(CryptoError) ? ex : CallbackError.new(ex)
      end
      @failure || @destroy_requested ? ErrorCode::CallbackFailure.value : 0
    end

    private def conn : LibNgtcp2::Conn*
      raise DestroyedError.new if destroyed?
      raise InvalidStateError.new("Connection is still being initialized") if @native.conn.null?
      @native.conn
    end

    # Calls into C. Returns nil if a callback destroyed the connection. Raises
    # what a callback raised.
    #
    # If *exclusive*, C does not allow the call while another is in progress. If
    # *coalescing*, it does while a packet is incomplete.
    private def call(*, exclusive : Bool = false, coalescing : Bool = false, & : LibNgtcp2::Conn* -> T) : T? forall T
      conn = self.conn
      raise InvalidStateError.new("Not allowed inside of a callback") if exclusive && @depth > 0
      raise InvalidStateError.new("The current packet is incomplete") if @coalescing && !coalescing
      @depth += 1
      begin
        result = yield conn
      ensure
        @depth -= 1
        release if @depth == 0 && @destroy_requested
      end
      raise_failure
      result unless destroyed?
    end

    private def raise_failure : Nil
      return unless failure = @failure
      @failure = nil if @depth == 0
      raise failure
    end

    private def check(status : Int) : Nil
      fail(status) if status < 0
    end

    private def fail(status : Int) : NoReturn
      case status
      when ErrorCode::Crypto.value, ErrorCode::CallbackFailure.value
        # A failed callback without an exception is one of libngtcp2_crypto.
        raise crypto_error
      when ErrorCode::RequiredTransportParam.value
        # One is missing if they were being processed. If the server sent none at
        # all, that is noticed later. `TLSCallbacks.client_hello` checks clients.
        if server? || LibOpenSSLExt.get_state(@native.ssl) == LibOpenSSLExt::ST_CR_ENCRYPTED_EXTENSIONS
          raise LibraryError.for(status)
        end
        LibOpenSSLExt.err_clear_error
        fail_without_transport_params
      else
        raise LibraryError.for(status)
      end
    end

    # The clock must not run backwards, or ngtcp2 aborts the process.
    private def advance(timestamp : UInt64) : UInt64
      @last_timestamp = Math.max(timestamp, @last_timestamp)
    end
  end
end

require "./connection/*"
