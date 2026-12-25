module Ngtcp2
  # The address a server asks clients to move to after the handshake
  # (RFC 9000 section 9.6). See `TransportParams#preferred_address` and
  # `Callbacks#on_select_preferred_address`.
  struct PreferredAddress
    # Used by the client to reach the preferred address; the server has to
    # route it to the connection.
    getter connection_id : ConnectionID
    getter stateless_reset_token : StatelessResetToken
    getter ipv4 : Socket::IPAddress?
    getter ipv6 : Socket::IPAddress?

    def initialize(@connection_id : ConnectionID, @stateless_reset_token : StatelessResetToken,
                   *, @ipv4 : Socket::IPAddress? = nil, @ipv6 : Socket::IPAddress? = nil)
      raise ArgumentError.new("A preferred address needs a connection ID") if @connection_id.empty?
      raise ArgumentError.new("A preferred address needs an IPv4 or an IPv6 address") unless @ipv4 || @ipv6
      @ipv4.try { |ip| raise ArgumentError.new("Not an IPv4 address: #{ip}") unless ip.family.inet? }
      @ipv6.try { |ip| raise ArgumentError.new("Not an IPv6 address: #{ip}") unless ip.family.inet6? }
    end

    # :nodoc:
    #
    # Returns nil if the peer sent neither address.
    def self.from(native : LibNgtcp2::PreferredAddr*) : self?
      value = native.value
      in4 = value.ipv4
      in6 = value.ipv6
      ipv4 = Socket::IPAddress.from(pointerof(in4).as(LibC::Sockaddr*), sizeof(LibC::SockaddrIn)) if value.ipv4_present != 0
      ipv6 = Socket::IPAddress.from(pointerof(in6).as(LibC::Sockaddr*), sizeof(LibC::SockaddrIn6)) if value.ipv6_present != 0
      return unless ipv4 || ipv6
      new(ConnectionID.new(value.cid), StatelessResetToken.new(value.stateless_reset_token), ipv4: ipv4, ipv6: ipv6)
    end

    # :nodoc:
    def to_native : LibNgtcp2::PreferredAddr
      native = LibNgtcp2::PreferredAddr.new
      native.cid = @connection_id.to_native
      native.stateless_reset_token = @stateless_reset_token.to_static_array
      if ipv4 = @ipv4
        native.ipv4 = ipv4.to_unsafe.as(LibC::SockaddrIn*).value
        native.ipv4_present = 1
      end
      if ipv6 = @ipv6
        native.ipv6 = ipv6.to_unsafe.as(LibC::SockaddrIn6*).value
        native.ipv6_present = 1
      end
      native
    end
  end
end
