module Ngtcp2
  # Wrapper for preferred address transport parameter
  #
  # The preferred address allows a QUIC server to provide alternate network
  # addresses during the handshake. This is useful for:
  # - Load balancing: directing clients to different server IPs
  # - NAT rebinding: helping clients behind NAT find optimal paths
  # - Address migration: moving connections to better network interfaces
  # - IPv4/IPv6 migration: supporting dual-stack deployments
  #
  # The server advertises the preferred address in the TLS handshake, and the
  # client may choose to migrate the connection to that address after the
  # handshake completes.
  #
  # ## Usage Example - Server Configuration
  #
  # ```
  # # Generate a new connection ID for the preferred address
  # preferred_cid = Ngtcp2::ConnectionID.random
  #
  # # Create a stateless reset token (should be cryptographically random)
  # reset_token = Random::Secure.random_bytes(16)
  #
  # # Configure preferred addresses (can specify IPv4, IPv6, or both)
  # preferred_addr = Ngtcp2::PreferredAddress.new(
  #   cid: preferred_cid,
  #   ipv4: Socket::IPAddress.new("192.0.2.1", 4433),
  #   ipv6: Socket::IPAddress.new("2001:db8::1", 4433),
  #   stateless_reset_token: reset_token
  # )
  #
  # # Set preferred address in transport parameters
  # params = Ngtcp2::TransportParams.new
  # params.preferred_address = preferred_addr
  #
  # # Create server connection with preferred address
  # connection = Ngtcp2::Connection.server_new(
  #   dcid: dcid,
  #   scid: scid,
  #   path: path,
  #   version: version,
  #   callbacks: callbacks,
  #   settings: settings,
  #   transport_params: params
  # )
  # ```
  #
  # ## IPv4-Only or IPv6-Only Configuration
  #
  # ```
  # # IPv4 only
  # preferred_addr = Ngtcp2::PreferredAddress.new(
  #   cid: preferred_cid,
  #   ipv4: Socket::IPAddress.new("192.0.2.1", 4433),
  #   stateless_reset_token: reset_token
  # )
  #
  # # IPv6 only
  # preferred_addr = Ngtcp2::PreferredAddress.new(
  #   cid: preferred_cid,
  #   ipv6: Socket::IPAddress.new("2001:db8::1", 4433),
  #   stateless_reset_token: reset_token
  # )
  # ```
  class PreferredAddress
    # The connection ID to use when migrating to the preferred address.
    #
    # ```
    # pref.cid # => Ngtcp2::ConnectionID
    # ```
    getter cid : ConnectionID

    # The preferred IPv4 address and port, or `nil` if not provided.
    #
    # ```
    # if ipv4 = pref.ipv4
    #   puts "IPv4 preferred address: #{ipv4}"
    # end
    # ```
    getter ipv4 : Socket::IPAddress?

    # The preferred IPv6 address and port, or `nil` if not provided.
    #
    # ```
    # if ipv6 = pref.ipv6
    #   puts "IPv6 preferred address: #{ipv6}"
    # end
    # ```
    getter ipv6 : Socket::IPAddress?

    # The 16-byte stateless reset token for the preferred address.
    # This allows the server to reset the connection without state.
    #
    # ```
    # pref.stateless_reset_token.size # => 16
    # ```
    getter stateless_reset_token : Bytes

    # Creates a new `PreferredAddress` with the specified parameters.
    #
    # At least one of `ipv4` or `ipv6` should be provided, though both can be
    # specified to support dual-stack clients. The client will choose which
    # address family to use based on its network configuration.
    #
    # - `cid` - A new connection ID for the preferred address path
    # - `ipv4` - Optional IPv4 address and port
    # - `ipv6` - Optional IPv6 address and port
    # - `stateless_reset_token` - Must be exactly 16 random bytes
    #
    # Raises `ArgumentError` if the stateless reset token is not 16 bytes.
    #
    # ```
    # pref = Ngtcp2::PreferredAddress.new(
    #   cid: Ngtcp2::ConnectionID.random,
    #   ipv4: Socket::IPAddress.new("192.0.2.1", 4433),
    #   stateless_reset_token: Random::Secure.random_bytes(16)
    # )
    # ```
    def initialize(
      @cid : ConnectionID,
      @ipv4 : Socket::IPAddress? = nil,
      @ipv6 : Socket::IPAddress? = nil,
      @stateless_reset_token : Bytes = Bytes.new(16),
    )
      raise ArgumentError.new("Stateless reset token must be 16 bytes") unless @stateless_reset_token.size == 16
    end

    # :nodoc:
    # Converts to the low-level `LibNgtcp2::PreferredAddr` structure.
    #
    # This is used internally when setting transport parameters.
    #
    # ```
    # lib_addr = pref.to_lib
    # ```
    def to_lib : LibNgtcp2::PreferredAddr
      pref_addr = LibNgtcp2::PreferredAddr.new
      pref_addr.cid = @cid.to_unsafe.value

      if ipv4 = @ipv4
        pref_addr.ipv4 = ipv4.to_unsafe.as(LibC::SockaddrIn*).value
        pref_addr.ipv4_present = 1_u8
      else
        pref_addr.ipv4_present = 0_u8
      end

      if ipv6 = @ipv6
        pref_addr.ipv6 = ipv6.to_unsafe.as(LibC::SockaddrIn6*).value
        pref_addr.ipv6_present = 1_u8
      else
        pref_addr.ipv6_present = 0_u8
      end

      16.times { |i| pref_addr.stateless_reset_token[i] = @stateless_reset_token[i] }

      pref_addr
    end
  end
end
