require "log"

module Ngtcp2
  # Crystal wrapper for ngtcp2 connection handle
  #
  # This wrapper provides a Crystal-friendly interface to ngtcp2 connection operations,
  # eliminating the need for manual pointer casting throughout the codebase.
  class Connection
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

    # Factory method to create from a void pointer handle
    #
    # Note: This creates a lightweight wrapper without user_data.
    # Use client_new/server_new for full connection creation.
    def self.from_handle(handle : Pointer(Void)) : Connection
      new(handle.as(Pointer(LibNgtcp2::Conn)), Pointer(Void).null)
    end

    # Create a new client connection
    #
    # This wraps ngtcp2_conn_client_new_versioned with all required parameters.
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

    # Create a new server connection
    #
    # This wraps ngtcp2_conn_server_new_versioned with all required parameters.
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

    # Destroy the connection and free resources
    def destroy
      return if @handle.null?
      return unless @owns_handle # Only destroy if we own the handle
      Log.debug { "Destroying connection" }
      LibNgtcp2.ngtcp2_conn_del(@handle)
      @handle = Pointer(LibNgtcp2::Conn).null
    end

    # Finalize method called by GC to clean up resources
    def finalize
      destroy
    end

    # Check if the connection has been destroyed
    def destroyed? : Bool
      @handle.null?
    end

    # Connection State Queries

    # Check if handshake has completed
    def handshake_completed? : Bool
      LibNgtcp2.ngtcp2_conn_get_handshake_completed(@handle) != 0
    end

    # Check if connection is in closing period
    def in_closing_period? : Bool
      LibNgtcp2.ngtcp2_conn_in_closing_period(@handle) != 0
    end

    # Check if connection is in draining period
    def in_draining_period? : Bool
      LibNgtcp2.ngtcp2_conn_in_draining_period(@handle) != 0
    end

    # Check if this is a server connection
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

    # Returns the raw connection pointer for FFI integration
    #
    # This allows Connection to be passed directly to ngtcp2 functions that
    # haven't been wrapped yet.
    def to_unsafe : Pointer(LibNgtcp2::Conn)
      @handle
    end
  end
end

require "./connection/packets"
require "./connection/streams"
require "./connection/paths"
require "./connection/info"
