require "log"
require "../bindings/lib_ssl_ext"

module Ngtcp2
  # Wrapper for OpenSSL SSL_SESSION
  #
  # Provides safe memory management and serialization for TLS session
  # tickets used in 0-RTT resumption.
  #
  # ## Usage
  #
  # ```
  # # Extract session from SSL object
  # session = ssl.session
  #
  # # Serialize for storage
  # bytes = session.to_bytes
  #
  # # Deserialize later
  # restored = Ngtcp2::SSLSession.from_bytes(bytes)
  #
  # # Restore to SSL object
  # ssl.session = restored
  # ```
  class SSLSession
    Log = ::Log.for(self)

    @handle : Void*
    @freed : Bool = false

    # Create from raw SSL_SESSION handle (takes ownership)
    #
    # The SSLSession takes ownership of the handle and will free it
    # when garbage collected.
    def initialize(@handle : Void*)
      raise ArgumentError.new("Null session handle") if @handle.null?
      Log.trace { "Created SSLSession wrapper" }
    end

    # Deserialize from DER-encoded bytes
    #
    # Returns nil if deserialization fails or data is invalid.
    def self.from_bytes(data : Bytes) : SSLSession?
      return nil if data.empty?

      ptr = data.to_unsafe
      ptr_ref = pointerof(ptr)
      handle = LibSSLExt.d2i_SSL_SESSION(nil, ptr_ref, data.size.to_i64)
      return nil if handle.null?

      Log.trace { "Deserialized SSLSession from #{data.size} bytes" }
      new(handle)
    end

    # Serialize to DER-encoded bytes
    #
    # Returns empty Bytes if serialization fails.
    def to_bytes : Bytes
      # First call gets length
      len = LibSSLExt.i2d_SSL_SESSION(@handle, nil)
      return Bytes.empty if len <= 0

      # Second call serializes
      buffer = Bytes.new(len)
      ptr = buffer.to_unsafe
      LibSSLExt.i2d_SSL_SESSION(@handle, pointerof(ptr))

      Log.trace { "Serialized SSLSession to #{len} bytes" }
      buffer
    end

    # Duplicate with incremented reference count
    #
    # Creates a new SSLSession pointing to the same underlying SSL_SESSION
    # with an incremented reference count.
    def dup : SSLSession
      result = LibSSLExt.SSL_SESSION_up_ref(@handle)
      raise "Failed to increment session reference" if result != 1
      Log.trace { "Duplicated SSLSession (ref count incremented)" }
      SSLSession.new(@handle)
    end

    # Get raw handle for FFI calls
    #
    # Returns the underlying SSL_SESSION pointer.
    def to_unsafe : Void*
      @handle
    end

    # Check if the session has been freed
    def freed? : Bool
      @freed
    end

    # Free the SSL_SESSION
    #
    # Safe to call multiple times (idempotent).
    def free : Nil
      return if @freed
      Log.trace { "Freeing SSLSession" }
      LibSSLExt.SSL_SESSION_free(@handle)
      @freed = true
    end

    # Finalize on garbage collection
    def finalize
      free
    end
  end
end
