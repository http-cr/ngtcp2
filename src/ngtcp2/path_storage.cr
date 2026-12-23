module Ngtcp2
  # Crystal wrapper for `ngtcp2_path_storage` providing safe path initialization.
  #
  # This wrapper provides a Crystal-friendly interface to ngtcp2 path storage,
  # which owns the local and remote network address buffers for a QUIC path.
  #
  # ```
  # local = Socket::IPAddress.new("127.0.0.1", 8080)
  # remote = Socket::IPAddress.new("127.0.0.1", 4433)
  # path = Ngtcp2::PathStorage.new(local, remote)
  # ```
  class PathStorage
    @storage : LibNgtcp2::PathStorage

    # Create a PathStorage from local and remote addresses
    #
    # ```
    # local = Socket::IPAddress.new("127.0.0.1", 8080)
    # remote = Socket::IPAddress.new("127.0.0.1", 9090)
    # path = Ngtcp2::PathStorage.new(local, remote)
    # ```
    def initialize(local : Socket::IPAddress, remote : Socket::IPAddress)
      @storage = LibNgtcp2::PathStorage.new
      LibNgtcp2.ngtcp2_path_storage_zero(pointerof(@storage))

      # Normalize localhost addresses (replace 0.0.0.0 with 127.0.0.1 for localhost testing)
      normalized_local = normalize_local_address(local, remote)

      LibNgtcp2.ngtcp2_path_storage_init(
        pointerof(@storage),
        normalized_local.to_unsafe,
        to_socklen(normalized_local.size),
        remote.to_unsafe,
        to_socklen(remote.size),
        Pointer(Void).null
      )
    end

    # Create a PathStorage from a LibNgtcp2::PathStorage struct
    #
    # Used when wrapping path storage from ngtcp2 callbacks.
    #
    # ```
    # path = PathStorage.new(lib_path_storage)
    # ```
    def initialize(@storage : LibNgtcp2::PathStorage)
    end

    # Create a PathStorage from hostname/IP strings and ports
    #
    # This resolves hostnames to IP addresses automatically.
    #
    # ```
    # # Using IP addresses
    # path = PathStorage.from_host("127.0.0.1", 8080, "127.0.0.1", 9090)
    #
    # # Using hostnames (will be resolved)
    # path = PathStorage.from_host("localhost", 8080, "example.com", 443)
    # ```
    def self.from_host(
      local_host : String,
      local_port : Int32,
      remote_host : String,
      remote_port : Int32,
    ) : PathStorage
      # Resolve hostnames to IP addresses
      local_addr = resolve_address(local_host, local_port)
      remote_addr = resolve_address(remote_host, remote_port)

      new(local_addr, remote_addr)
    end

    # Resolve hostname/IP to Socket::IPAddress
    private def self.resolve_address(host : String, port : Int32) : Socket::IPAddress
      # Try to parse as IP address first
      begin
        return Socket::IPAddress.new(host, port)
      rescue Socket::Error
        # Not a valid IP, try hostname resolution
      end

      # Resolve hostname
      addrinfo = Socket::Addrinfo.resolve(
        host,
        port,
        Socket::Family::UNSPEC,
        Socket::Type::DGRAM,
        Socket::Protocol::UDP
      ).first

      Socket::IPAddress.from(addrinfo.ip_address, addrinfo.size)
    end

    # Returns a pointer to the embedded `LibNgtcp2::Path` structure.
    #
    # The path pointer is used by ngtcp2 for most connection operations.
    #
    # ```
    # path = Ngtcp2::PathStorage.from_host("127.0.0.1", 8080, "127.0.0.1", 4433)
    # path_ptr = path.path
    # ```
    def path : Pointer(LibNgtcp2::Path)
      pointerof(@storage).as(Pointer(LibNgtcp2::Path))
    end

    # :nodoc:
    # Returns a pointer to the underlying `LibNgtcp2::PathStorage` for FFI integration.
    #
    # This allows `PathStorage` to be passed directly to ngtcp2 functions.
    #
    # ```
    # path = Ngtcp2::PathStorage.from_host("127.0.0.1", 8080, "127.0.0.1", 4433)
    # storage_ptr = path.to_unsafe
    # ```
    def to_unsafe : Pointer(LibNgtcp2::PathStorage)
      pointerof(@storage)
    end

    # Copy path data from another PathStorage
    #
    # This copies both local and remote address data from the source path.
    # This assumes the current PathStorage has been initialized with sufficient
    # buffer space for the address data.
    #
    # ```
    # source = PathStorage.new(local_addr, remote_addr)
    # dest = PathStorage.new(Socket::IPAddress.new("0.0.0.0", 0), Socket::IPAddress.new("0.0.0.0", 0))
    # dest.copy_from(source)
    # ```
    def copy_from(other : PathStorage) : self
      LibNgtcp2.ngtcp2_path_copy(path, other.path)
      self
    end

    # Equality check using ngtcp2_path_eq
    #
    # Compares two paths to determine if they represent the same
    # network path (same local and remote addresses).
    #
    # ```
    # path1 == path2 # => true or false
    # ```
    def ==(other : PathStorage) : Bool
      LibNgtcp2.ngtcp2_path_eq(path, other.path) != 0
    end

    private def normalize_local_address(local : Socket::IPAddress, remote : Socket::IPAddress) : Socket::IPAddress
      # Replace 0.0.0.0 with 127.0.0.1 for localhost testing
      if local.address == "0.0.0.0" && remote.address.starts_with?("127.")
        Socket::IPAddress.new("127.0.0.1", local.port)
      else
        local
      end
    end

    private def to_socklen(size : Int32) : LibC::SocklenT
      LibC::SocklenT.new(size)
    end
  end
end
