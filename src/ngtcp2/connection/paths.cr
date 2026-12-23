module Ngtcp2
  class Connection
    # Connection Migration

    # Initiate connection migration to a new path
    #
    # This starts the path validation process for the new path.
    #
    # ```
    # new_path = PathStorage.new(new_local, new_remote)
    # connection.initiate_migration(new_path, timestamp)
    # ```
    def initiate_migration(path : PathStorage, timestamp : UInt64)
      result = LibNgtcp2.ngtcp2_conn_initiate_migration(@handle, path.path, timestamp)
      Ngtcp2.check_error(result, "Failed to initiate migration")
    end

    # Initiate immediate path migration without validation
    #
    # Unlike `initiate_migration`, this performs migration without
    # path validation. This should only be used when the peer has
    # validated the path already (e.g., through PMTUD or explicit
    # path validation).
    #
    # Parameters:
    # - path: The new path to migrate to
    # - timestamp: Current timestamp
    #
    # ```
    # new_path = PathStorage.new(new_local, new_remote)
    # connection.initiate_immediate_migration(new_path, timestamp)
    # ```
    def initiate_immediate_migration(path : PathStorage, timestamp : UInt64)
      result = LibNgtcp2.ngtcp2_conn_initiate_immediate_migration(@handle, path.path, timestamp)
      Ngtcp2.check_error(result, "Failed to initiate immediate migration")
    end

    # Set user data for the current path
    #
    # This attaches application-specific data to the current path.
    # Useful for tracking path-specific context during connection
    # migration.
    #
    # Parameters:
    # - user_data: Pointer to application data
    #
    # ```
    # path_context = MyPathContext.new
    # connection.path_user_data = Box.box(path_context)
    # ```
    def path_user_data=(user_data : Void*)
      LibNgtcp2.ngtcp2_conn_set_path_user_data(@handle, user_data)
    end

    # Set the local address for this connection
    #
    # ```
    # local_addr = Socket::IPAddress.new("127.0.0.1", 8080)
    # connection.local_addr = local_addr
    # ```
    def local_addr=(addr : Socket::IPAddress)
      addr_struct = LibNgtcp2::Addr.new
      addr_struct.addr = addr.to_unsafe
      addr_struct.addrlen = addr.size
      LibNgtcp2.ngtcp2_conn_set_local_addr(@handle, pointerof(addr_struct))
    end

    # Returns a pointer to the connection's current `LibNgtcp2::Path` structure.
    #
    # ```
    # current_path = connection.path
    # ```
    def path : Pointer(LibNgtcp2::Path)
      LibNgtcp2.ngtcp2_conn_get_path(@handle)
    end

    # Get the maximum UDP payload size for the current path
    #
    # ```
    # max_size = connection.path_max_tx_udp_payload_size
    # ```
    def path_max_tx_udp_payload_size : Int32
      LibNgtcp2.ngtcp2_conn_get_path_max_tx_udp_payload_size(@handle).to_i
    end

    # Connection ID Queries

    # Get the destination connection ID
    #
    # Returns the current destination CID as a ConnectionID.
    #
    # ```
    # dcid = connection.dcid
    # puts "DCID: #{dcid.to_hex}"
    # ```
    def dcid : ConnectionID
      cid_ptr = LibNgtcp2.ngtcp2_conn_get_dcid(@handle)
      ConnectionID.from_pointer(cid_ptr)
    end

    # Get the source connection IDs
    #
    # Returns an array of source connection IDs.
    #
    # ```
    # scids = connection.scid
    # scids.each { |cid| puts "SCID: #{cid.to_hex}" }
    # ```
    def scid : Array(ConnectionID)
      # Allocate buffer for up to 8 CIDs (typical max)
      buffer = Pointer(LibNgtcp2::CID).malloc(8)
      count = LibNgtcp2.ngtcp2_conn_get_scid(@handle, buffer, 8)

      result = Array(ConnectionID).new
      count.times do |i|
        result << ConnectionID.from_pointer(buffer + i)
      end
      result
    end

    # Get active destination connection IDs
    #
    # Returns an array of currently active destination connection IDs
    # with their associated metadata (sequence number, path, and
    # stateless reset token).
    #
    # ```
    # active_dcids = connection.active_dcid
    # active_dcids.each do |dcid_info|
    #   puts "Seq: #{dcid_info.sequence}, CID: #{dcid_info.cid.to_hex}"
    # end
    # ```
    def active_dcid : Array(ActiveConnectionID)
      # Allocate buffer for up to 8 active DCIDs
      buffer = Slice(LibNgtcp2::CidToken).new(8)
      count = LibNgtcp2.ngtcp2_conn_get_active_dcid(
        @handle,
        buffer.to_unsafe,
        LibC::SizeT.new(8)
      )

      result = Array(ActiveConnectionID).new
      count.times do |i|
        result << ActiveConnectionID.from_cid_token(buffer[i])
      end
      result
    end

    # Get the client's initial destination connection ID
    #
    # Returns the initial DCID that was sent by the client in its
    # first packet. This is useful for connection validation and
    # token generation.
    #
    # ```
    # initial_dcid = connection.client_initial_dcid
    # puts "Client initial DCID: #{initial_dcid.to_hex}"
    # ```
    def client_initial_dcid : ConnectionID
      cid_ptr = LibNgtcp2.ngtcp2_conn_get_client_initial_dcid(@handle)
      ConnectionID.from_pointer(cid_ptr)
    end
  end
end
