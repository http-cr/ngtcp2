require "log"

module Ngtcp2
  # Crystal wrapper for an `ngtcp2_conn` QUIC connection handle.
  #
  # Manages the lifecycle, packet I/O, streams, path migration, flow control,
  # and TLS integration for both client and server QUIC connections.
  #
  # ```
  # connection = Ngtcp2::Connection.client_new(
  #   dcid: dcid,
  #   scid: scid,
  #   path: path.path,
  #   version: 0x00000001_u32,
  #   callbacks: callbacks,
  #   settings: settings,
  #   transport_params: params
  # )
  # ```
  class Connection
    # Logger for `Ngtcp2::Connection` events.
    Log = ::Log.for(self)

    private enum Mode
      Client
      Server
    end

    @handle : Pointer(LibNgtcp2::Conn)
    @user_data : Void*  # Keep boxed callbacks alive
    @owns_handle : Bool # Track if this wrapper owns the handle (vs temporary wrapper)

    # Private constructor for wrapping existing handles
    private def initialize(@handle, @user_data = Pointer(Void).null, @owns_handle = false)
      raise ArgumentError.new("null connection handle") if @handle.null?
      Log.debug { "Wrapped existing connection handle (owns=#{@owns_handle})" }
    end

    # Private constructor for creating new connections
    private def initialize(
      mode : Mode,
      dcid : ConnectionID,
      scid : ConnectionID,
      path : Pointer(LibNgtcp2::Path),
      version : UInt32,
      callbacks : Callbacks,
      settings : Settings,
      transport_params : TransportParams,
    )
      # Box callbacks for ngtcp2 user_data
      @user_data = Memory.box(callbacks)
      @handle = Pointer(LibNgtcp2::Conn).null
      @owns_handle = true # New connections own their handle

      mem = LibNgtcp2.ngtcp2_mem_default
      result = case mode
               when Mode::Client
                 LibNgtcp2.ngtcp2_conn_client_new_versioned(
                   pointerof(@handle), dcid.to_unsafe, scid.to_unsafe, path, version,
                   LibNgtcp2::NGTCP2_CALLBACKS_VERSION, callbacks.to_unsafe,
                   LibNgtcp2::NGTCP2_SETTINGS_VERSION, settings.to_unsafe,
                   LibNgtcp2::NGTCP2_TRANSPORT_PARAMS_VERSION, transport_params.to_unsafe,
                   mem, @user_data
                 )
               when Mode::Server
                 LibNgtcp2.ngtcp2_conn_server_new_versioned(
                   pointerof(@handle), dcid.to_unsafe, scid.to_unsafe, path, version,
                   LibNgtcp2::NGTCP2_CALLBACKS_VERSION, callbacks.to_unsafe,
                   LibNgtcp2::NGTCP2_SETTINGS_VERSION, settings.to_unsafe,
                   LibNgtcp2::NGTCP2_TRANSPORT_PARAMS_VERSION, transport_params.to_unsafe,
                   mem, @user_data
                 )
               end

      Ngtcp2.check_error(result, "Failed to create #{mode.to_s.downcase} connection") if result && result != 0
      raise ArgumentError.new("Connection handle is null after successful creation") if @handle.null?
      Log.info { "Created #{mode.to_s.downcase} connection (dcid=#{dcid}, scid=#{scid})" }
    end

    # Wraps a raw `ngtcp2_conn*` handle in a non-owning `Connection` instance.
    #
    # Used internally by callback dispatchers. Use `.client_new` or `.server_new`
    # when creating a new QUIC connection.
    #
    # ```
    # conn = Ngtcp2::Connection.from_handle(raw_conn_ptr)
    # ```
    def self.from_handle(handle : Pointer(Void)) : Connection
      new(handle.as(Pointer(LibNgtcp2::Conn)), Pointer(Void).null)
    end

    # Creates a new client QUIC `Connection`.
    #
    # Wraps `ngtcp2_conn_client_new_versioned` with the given connection IDs,
    # network *path*, QUIC *version*, *callbacks*, *settings*, and *transport_params*.
    #
    # ```
    # conn = Ngtcp2::Connection.client_new(
    #   dcid: dcid,
    #   scid: scid,
    #   path: path.path,
    #   version: 0x00000001_u32,
    #   callbacks: callbacks,
    #   settings: settings,
    #   transport_params: params
    # )
    # ```
    def self.client_new(
      dcid : ConnectionID,
      scid : ConnectionID,
      path : Pointer(LibNgtcp2::Path),
      version : UInt32,
      callbacks : Callbacks,
      settings : Settings,
      transport_params : TransportParams,
    ) : Connection
      new(Mode::Client, dcid, scid, path, version, callbacks, settings, transport_params)
    end

    # Creates a new server QUIC `Connection`.
    #
    # Wraps `ngtcp2_conn_server_new_versioned` with the given connection IDs,
    # network *path*, QUIC *version*, *callbacks*, *settings*, and *transport_params*.
    #
    # ```
    # conn = Ngtcp2::Connection.server_new(
    #   dcid: dcid,
    #   scid: scid,
    #   path: path.path,
    #   version: 0x00000001_u32,
    #   callbacks: callbacks,
    #   settings: settings,
    #   transport_params: params
    # )
    # ```
    def self.server_new(
      dcid : ConnectionID,
      scid : ConnectionID,
      path : Pointer(LibNgtcp2::Path),
      version : UInt32,
      callbacks : Callbacks,
      settings : Settings,
      transport_params : TransportParams,
    ) : Connection
      new(Mode::Server, dcid, scid, path, version, callbacks, settings, transport_params)
    end

    # Destroys the underlying `ngtcp2_conn` and releases its resources.
    #
    # Safe to call multiple times; no-op for non-owning wrappers created via `.from_handle`.
    #
    # ```
    # connection.destroy
    # ```
    def destroy
      return if @handle.null?
      return unless @owns_handle # Only destroy if we own the handle
      Log.debug { "Destroying connection" }
      LibNgtcp2.ngtcp2_conn_del(@handle)
      @handle = Pointer(LibNgtcp2::Conn).null
    end

    # Releases the underlying `ngtcp2_conn` on garbage collection if `destroy` was not called.
    #
    # ```
    # # Invoked automatically by the GC; prefer calling `destroy` explicitly.
    # connection.destroy
    # ```
    def finalize
      destroy
    end

    # Returns `true` if `destroy` has already been called on this connection.
    #
    # ```
    # connection.destroy
    # connection.destroyed? # => true
    # ```
    def destroyed? : Bool
      @handle.null?
    end

    # Connection State Queries

    # Returns `true` if the QUIC/TLS handshake has completed.
    #
    # ```
    # if connection.handshake_completed?
    #   stream = connection.open_bidi_stream
    # end
    # ```
    def handshake_completed? : Bool
      LibNgtcp2.ngtcp2_conn_get_handshake_completed(@handle) != 0
    end

    # Returns `true` if the connection has entered the closing period (RFC 9000 Section 10.2.1).
    #
    # ```
    # break if connection.in_closing_period?
    # ```
    def in_closing_period? : Bool
      LibNgtcp2.ngtcp2_conn_in_closing_period(@handle) != 0
    end

    # Returns `true` if the connection has entered the draining period (RFC 9000 Section 10.2.2).
    #
    # ```
    # break if connection.in_draining_period?
    # ```
    def in_draining_period? : Bool
      LibNgtcp2.ngtcp2_conn_in_draining_period(@handle) != 0
    end

    # Returns `true` if this connection was created as a QUIC server.
    #
    # ```
    # connection.server? # => false (for client connections)
    # ```
    def server? : Bool
      LibNgtcp2.ngtcp2_conn_is_server(@handle) != 0
    end

    # Check if the connection went through a retry
    #
    # ```
    # if connection.after_retry?
    #   puts "Connection was validated with retry packet"
    # end
    # ```
    def after_retry? : Bool
      LibNgtcp2.ngtcp2_conn_after_retry(@handle) != 0
    end

    # Get the connection close error information
    #
    # Returns the error that caused (or will cause) connection closure.
    #
    # ```
    # if ccerr = connection.connection_close_error
    #   puts "Connection closing: #{ccerr.error_code}"
    # end
    # ```
    def connection_close_error : LibNgtcp2::CcErr
      ptr = LibNgtcp2.ngtcp2_conn_get_ccerr(@handle)
      ptr.null? ? LibNgtcp2::CcErr.new : ptr.value
    end

    # Returns the raw `Pointer(LibNgtcp2::Conn)` handle for FFI integration.
    #
    # ```
    # raw_conn = connection.to_unsafe
    # ```
    def to_unsafe : Pointer(LibNgtcp2::Conn)
      @handle
    end
  end
end

require "./connection/packets"
require "./connection/streams"
require "./connection/paths"
require "./connection/info"
