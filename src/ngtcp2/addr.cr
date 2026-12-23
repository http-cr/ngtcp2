module Ngtcp2
  # Wrapper for ngtcp2_addr providing network address utilities
  #
  # Addr represents a network address in QUIC connections. It's used
  # in Path structures to define connection endpoints.
  #
  # The ngtcp2_addr struct contains a pointer to a sockaddr and its length.
  # This class manages the storage for the sockaddr data using ngtcp2's
  # SockaddrUnion type, which can hold IPv4 or IPv6 addresses.
  #
  # ## Usage
  #
  # ```
  # # Create from Socket::IPAddress
  # ip_addr = Socket::IPAddress.new("127.0.0.1", 8443)
  # addr = Ngtcp2::Addr.new(ip_addr)
  #
  # # Copy address data
  # dest = Ngtcp2::Addr.new
  # dest.copy_from(addr)
  # ```
  class Addr
    # Storage buffer that we own - ensures @addr.addr points to valid memory
    # we control rather than external memory that could be freed independently
    @storage : LibNgtcp2::SockaddrUnion
    @addr : LibNgtcp2::Addr

    # Initializes an empty `Addr` structure with an allocated `sockaddr` storage buffer.
    #
    # ```
    # addr = Ngtcp2::Addr.new
    # addr.copy_from_sockaddr(Socket::IPAddress.new("127.0.0.1", 8443))
    # ```
    def initialize
      @storage = LibNgtcp2::SockaddrUnion.new
      @addr = LibNgtcp2::Addr.new
      # Point addr to our storage buffer (all union fields share the same address)
      @addr.addr = pointerof(@storage).as(LibC::Sockaddr*)
      @addr.addrlen = 0_u32
    end

    # Initialize from a Socket::IPAddress
    #
    # ```
    # ip = Socket::IPAddress.new("127.0.0.1", 8443)
    # addr = Ngtcp2::Addr.new(ip)
    # ```
    def initialize(ip_address : Socket::IPAddress)
      @storage = LibNgtcp2::SockaddrUnion.new
      @addr = LibNgtcp2::Addr.new
      @addr.addr = pointerof(@storage).as(LibC::Sockaddr*)

      # Copy the address data into our storage buffer
      LibNgtcp2.ngtcp2_addr_copy_byte(
        pointerof(@addr),
        ip_address.to_unsafe,
        LibC::SocklenT.new(ip_address.size)
      )
    end

    # Copy address data from another Addr
    #
    # ```
    # source = Ngtcp2::Addr.new(Socket::IPAddress.new("127.0.0.1", 8443))
    # dest = Ngtcp2::Addr.new
    # dest.copy_from(source)
    # ```
    def copy_from(other : Addr) : self
      # Copy the address data into our storage buffer
      LibNgtcp2.ngtcp2_addr_copy_byte(
        pointerof(@addr),
        other.to_sockaddr,
        other.addrlen
      )
      self
    end

    # Copy address data from a Socket::IPAddress
    #
    # ```
    # addr = Ngtcp2::Addr.new
    # addr.copy_from_sockaddr(Socket::IPAddress.new("127.0.0.1", 8443))
    # ```
    def copy_from_sockaddr(ip_address : Socket::IPAddress) : self
      # Copy the address data into our storage buffer
      LibNgtcp2.ngtcp2_addr_copy_byte(
        pointerof(@addr),
        ip_address.to_unsafe,
        LibC::SocklenT.new(ip_address.size)
      )
      self
    end

    # Returns the raw `LibC::Sockaddr*` pointer to the stored address.
    #
    # ```
    # addr = Ngtcp2::Addr.new(Socket::IPAddress.new("127.0.0.1", 8443))
    # ptr = addr.to_sockaddr
    # ```
    def to_sockaddr : LibC::Sockaddr*
      @addr.addr
    end

    # Returns the byte length of the stored `sockaddr` structure.
    #
    # ```
    # addr = Ngtcp2::Addr.new(Socket::IPAddress.new("127.0.0.1", 8443))
    # addr.addrlen # => 16
    # ```
    def addrlen : LibC::SocklenT
      @addr.addrlen
    end

    # Get the Socket::IPAddress representation
    #
    # ```
    # addr = Ngtcp2::Addr.new(Socket::IPAddress.new("127.0.0.1", 8443))
    # ip = addr.to_ip_address
    # puts ip.address # => "127.0.0.1"
    # puts ip.port    # => 8443
    # ```
    def to_ip_address : Socket::IPAddress
      Socket::IPAddress.from(@addr.addr, @addr.addrlen)
    end

    # :nodoc:
    # Returns a pointer to the underlying `LibNgtcp2::Addr` struct for FFI calls.
    #
    # ```
    # addr = Ngtcp2::Addr.new(Socket::IPAddress.new("127.0.0.1", 8443))
    # raw_ptr = addr.to_unsafe
    # ```
    def to_unsafe : Pointer(LibNgtcp2::Addr)
      pointerof(@addr)
    end

    # Formats the address as `"ip:port"` and writes it to *io*.
    #
    # ```
    # addr = Ngtcp2::Addr.new(Socket::IPAddress.new("127.0.0.1", 8443))
    # addr.to_s # => "127.0.0.1:8443"
    # ```
    def to_s(io : IO)
      ip = to_ip_address
      io << ip.address << ":" << ip.port
    end
  end
end
