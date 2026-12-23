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
    # Logger for `Ngtcp2::SSLSession` events.
    Log = ::Log.for(self)

    @handle : Void*
    @freed : Bool = false

    # Wraps a raw OpenSSL `SSL_SESSION*` handle, taking ownership so it is freed
    # on `free` or garbage collection.
    #
    # Raises `ArgumentError` if *handle* is null.
    #
    # ```
    # session = Ngtcp2::SSLSession.new(raw_ssl_session_ptr)
    # ```
    def initialize(@handle : Void*)
      raise ArgumentError.new("Null session handle") if @handle.null?
      Log.trace { "Created SSLSession wrapper" }
    end

    # Deserializes an `SSLSession` from DER-encoded bytes, returning `nil` if invalid.
    #
    # ```
    # if session = Ngtcp2::SSLSession.from_bytes(saved_bytes)
    #   ssl.session = session
    # end
    # ```
    def self.from_bytes(data : Bytes) : SSLSession?
      return nil if data.empty?

      ptr = data.to_unsafe
      ptr_ref = pointerof(ptr)
      handle = LibSSLExt.d2i_SSL_SESSION(nil, ptr_ref, data.size.to_i64)
      return nil if handle.null?

      Log.trace { "Deserialized SSLSession from #{data.size} bytes" }
      new(handle)
    end

    # Serializes this session to DER-encoded bytes (returns empty `Bytes` on failure).
    #
    # ```
    # der_bytes = session.to_bytes
    # ```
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

    # Duplicates this `SSLSession` by incrementing OpenSSL's reference count.
    #
    # ```
    # copy = session.dup
    # ```
    def dup : SSLSession
      result = LibSSLExt.SSL_SESSION_up_ref(@handle)
      raise "Failed to increment session reference" if result != 1
      Log.trace { "Duplicated SSLSession (ref count incremented)" }
      SSLSession.new(@handle)
    end

    # Returns the underlying `SSL_SESSION*` pointer for FFI calls.
    #
    # ```
    # raw_ptr = session.to_unsafe
    # ```
    def to_unsafe : Void*
      @handle
    end

    # Returns `true` if `free` has already been called on this session.
    #
    # ```
    # session.free
    # session.freed? # => true
    # ```
    def freed? : Bool
      @freed
    end

    # Frees the underlying OpenSSL `SSL_SESSION` (safe to call multiple times).
    #
    # ```
    # session.free
    # ```
    def free : Nil
      return if @freed
      Log.trace { "Freeing SSLSession" }
      LibSSLExt.SSL_SESSION_free(@handle)
      @freed = true
    end

    # Releases the underlying OpenSSL `SSL_SESSION` on garbage collection.
    #
    # ```
    # # Invoked automatically by the GC; prefer calling `free` explicitly.
    # session.free
    # ```
    def finalize
      free
    end
  end
end
