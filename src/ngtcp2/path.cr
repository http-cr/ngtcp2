require "socket"

module Ngtcp2
  # A network path: the local and remote address of a UDP flow. Immutable.
  #
  # ngtcp2 tells paths apart by both addresses, so the local address has to be
  # the actual one, and the same one in every call; a wildcard address works
  # only as long as it is used consistently and the connection never migrates
  # between local addresses.
  #
  # ```
  # local = Socket::IPAddress.new("127.0.0.1", 40000)
  # remote = Socket::IPAddress.new("127.0.0.1", 4433)
  # path = Ngtcp2::Path.new(local, remote)
  # path.remote.port # => 4433
  # ```
  class Path
    getter local : Socket::IPAddress
    getter remote : Socket::IPAddress

    @storage = LibNgtcp2::PathStorage.new

    def initialize(@local : Socket::IPAddress, @remote : Socket::IPAddress)
      unless @local.family == @remote.family
        raise ArgumentError.new("Address families differ: #{@local} and #{@remote}")
      end
      LibNgtcp2.path_storage_init(pointerof(@storage),
        @local.to_unsafe, @local.size, @remote.to_unsafe, @remote.size, nil)
    end

    # :nodoc:
    def self.from(path : LibNgtcp2::Path*) : self
      new(address(path.value.local), address(path.value.remote))
    end

    private def self.address(addr : LibNgtcp2::Addr) : Socket::IPAddress
      Socket::IPAddress.from(addr.addr, addr.addrlen.to_i32)
    end

    # :nodoc:
    def same?(path : LibNgtcp2::Path*) : Bool
      LibNgtcp2.path_eq(to_unsafe, path) != 0
    end

    def_equals_and_hash @local, @remote

    def to_s(io : IO) : Nil
      io << @local << " -> " << @remote
    end

    # :nodoc:
    def to_unsafe : LibNgtcp2::Path*
      pointerof(@storage).as(LibNgtcp2::Path*)
    end
  end
end
