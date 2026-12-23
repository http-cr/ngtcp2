require "log"

module Ngtcp2
  # Exception class for ngtcp2 errors.
  #
  # This wraps ngtcp2 library error codes and provides Crystal-idiomatic
  # error handling with detailed error information. The library automatically
  # raises the appropriate error subclass based on the error code.
  #
  # ## Error Hierarchy
  #
  # - `Error` - Base exception class for all ngtcp2 errors
  #   - `StreamError` - Stream-related errors (stream not found, stream limit, etc.)
  #   - `FlowControlError` - Flow control violations
  #   - `CryptoError` - Cryptographic/TLS errors
  #   - `ProtocolError` - Protocol violations
  #
  # ## Common Rescue Patterns
  #
  # ### Basic Error Handling
  #
  # ```
  # begin
  #   connection.read_packet(path, packet_data, timestamp)
  # rescue ex : Ngtcp2::Error
  #   puts "QUIC error: #{ex.message}"
  #   puts "Error code: #{ex.code}"
  #   puts "Fatal: #{ex.fatal?}"
  #
  #   if ex.fatal?
  #     # Fatal errors require immediate connection closure
  #     connection.destroy
  #   end
  # end
  # ```
  #
  # ### Specific Error Types
  #
  # ```
  # begin
  #   stream.write(path, buffer, data, flags, timestamp)
  # rescue ex : Ngtcp2::StreamError
  #   case ex.lib_error
  #   when .stream_not_found?
  #     puts "Stream #{stream_id} not found - may have been closed"
  #   when .stream_limit?
  #     puts "Stream limit reached - wait for streams to close"
  #   when .stream_shut_wr?
  #     puts "Stream is shutdown for writing"
  #   else
  #     puts "Stream error: #{ex.message}"
  #   end
  # rescue ex : Ngtcp2::FlowControlError
  #   puts "Flow control limit reached - wait for window update"
  # rescue ex : Ngtcp2::CryptoError
  #   puts "Crypto error: #{ex.message}"
  #   # These are usually fatal
  #   connection.destroy if ex.fatal?
  # rescue ex : Ngtcp2::ProtocolError
  #   puts "Protocol violation: #{ex.message}"
  #   # Send connection close with appropriate error code
  #   transport_error = ex.quic_transport_error_code
  #   connection.close(transport_error)
  # end
  # ```
  #
  # ### Handling Multiple Operations
  #
  # ```
  # def handle_quic_operations(connection)
  #   begin
  #     # Read incoming packets
  #     connection.read_packet(path, packet_data, timestamp)
  #
  #     # Open a new stream
  #     stream = connection.open_bidi_stream
  #
  #     # Send data
  #     stream.write(path, buffer, data, flags, timestamp)
  #   rescue ex : Ngtcp2::StreamError
  #     # Handle stream-specific errors
  #     Log.warn { "Stream error: #{ex.message}" }
  #     # Continue operation - stream errors are usually non-fatal
  #   rescue ex : Ngtcp2::FlowControlError
  #     # Handle flow control - back off and retry later
  #     Log.warn { "Flow control blocked: #{ex.message}" }
  #     sleep 0.1.seconds
  #     retry
  #   rescue ex : Ngtcp2::CryptoError
  #     # Crypto errors are usually fatal
  #     Log.error { "Crypto error: #{ex.message}" }
  #     connection.close(ex.quic_transport_error_code)
  #     raise
  #   rescue ex : Ngtcp2::ProtocolError
  #     # Protocol violations require connection close
  #     Log.error { "Protocol error: #{ex.message}" }
  #     connection.close(ex.quic_transport_error_code)
  #     raise
  #   rescue ex : Ngtcp2::Error
  #     # Catch-all for other ngtcp2 errors
  #     Log.error { "QUIC error: #{ex.message} (code=#{ex.code}, fatal=#{ex.fatal?})" }
  #
  #     if ex.fatal?
  #       connection.destroy
  #       raise
  #     end
  #   end
  # end
  # ```
  #
  # ### Connection Close with Error Reporting
  #
  # ```
  # def close_connection_with_error(connection, error : Ngtcp2::Error)
  #   # Get the QUIC transport error code to send to peer
  #   transport_error = error.quic_transport_error_code
  #
  #   # Create connection close error info
  #   close_error = Ngtcp2::ConnectionCloseError.new
  #   close_error.error_code = transport_error
  #   close_error.reason = error.message.to_slice
  #
  #   # Close connection gracefully
  #   connection.write_connection_close(path, buffer, close_error, timestamp)
  #
  #   # Or for immediate closure
  #   connection.destroy if error.fatal?
  # end
  # ```
  #
  # ## Inspecting Error Details
  #
  # ```
  # rescue ex : Ngtcp2::Error
  #   # Get human-readable error string
  #   puts "Error: #{ex.error_string}"
  #
  #   # Get numeric error code
  #   puts "Code: #{ex.code}"
  #
  #   # Get corresponding LibError enum (if available)
  #   if lib_error = ex.lib_error
  #     puts "Library error: #{lib_error}"
  #   end
  #
  #   # Check if fatal (requires immediate closure)
  #   if ex.fatal?
  #     puts "This is a fatal error"
  #   end
  #
  #   # Get QUIC transport error code for wire protocol
  #   transport_error = ex.quic_transport_error_code
  #   puts "Transport error code: 0x#{transport_error.to_s(16)}"
  # ```
  class Error < Exception
    # The numeric ngtcp2 error code.
    #
    # ```
    # error = Ngtcp2::Error.new(-201)
    # error.code # => -201
    # ```
    getter code : Int32

    # The human-readable error string returned by `ngtcp2_strerror`.
    #
    # ```
    # error = Ngtcp2::Error.new(-201)
    # error.error_string # => "ERR_INVALID_ARGUMENT"
    # ```
    getter error_string : String

    # Creates a new `Error` for the given ngtcp2 error *code* and optional *message*.
    #
    # If *message* is omitted, the human-readable string from `ngtcp2_strerror` is used.
    #
    # ```
    # error = Ngtcp2::Error.new(-201, "Invalid QUIC argument")
    # error.message # => "Invalid QUIC argument"
    # ```
    def initialize(@code : Int32, message : String? = nil)
      @error_string = String.new(LibNgtcp2.ngtcp2_strerror(@code))
      super(message || @error_string)
    end

    # Check if this is a fatal error.
    #
    # Fatal errors indicate the connection must be closed immediately
    # and cannot be recovered from.
    #
    # ```
    # rescue ex : Ngtcp2::Error
    #   if ex.fatal?
    #     connection.destroy
    #   end
    # ```
    def fatal? : Bool
      LibNgtcp2.ngtcp2_err_is_fatal(@code) != 0
    end

    # Infer the QUIC transport error code from this library error.
    #
    # This converts internal ngtcp2 error codes to the corresponding
    # QUIC transport error codes defined in RFC 9000 for sending to peers.
    #
    # Returns the QUIC transport error code, or 0 if the error doesn't
    # map to a transport error.
    #
    # ```
    # rescue ex : Ngtcp2::Error
    #   transport_error = ex.quic_transport_error_code
    #   connection.close(transport_error)
    # ```
    def quic_transport_error_code : UInt64
      LibNgtcp2.ngtcp2_err_infer_quic_transport_error_code(@code)
    end

    # Convert to LibError enum if possible.
    #
    # This returns the typed enum value for the error code if it
    # corresponds to a known library error. Returns nil for unknown
    # or custom error codes.
    #
    # ```
    # rescue ex : Ngtcp2::Error
    #   if lib_error = ex.lib_error
    #     case lib_error
    #     when .stream_not_found?
    #       # Handle missing stream
    #     end
    #   end
    # ```
    def lib_error : LibNgtcp2::LibError?
      LibNgtcp2::LibError.from_value?(@code)
    end
  end

  # Stream-related errors.
  #
  # Raised when operations fail due to stream-specific issues:
  # - Stream not found (may have been closed)
  # - Stream ID blocked (limit reached)
  # - Stream in invalid state
  # - Stream shutdown for writing
  #
  # ## Example
  #
  # ```
  # rescue ex : Ngtcp2::StreamError
  #   case ex.lib_error
  #   when .stream_not_found?
  #     Log.warn { "Stream no longer exists" }
  #   when .stream_limit?
  #     Log.warn { "Too many streams open" }
  #   when .stream_shut_wr?
  #     Log.warn { "Stream already closed for writing" }
  #   end
  # ```
  class StreamError < Error; end

  # Flow control errors.
  #
  # Raised when flow control limits are exceeded:
  # - Data limit reached (need WINDOW_UPDATE)
  # - Stream data blocked
  #
  # These errors are typically recoverable by waiting for the peer
  # to send a flow control update (MAX_DATA or MAX_STREAM_DATA frames).
  #
  # ## Example
  #
  # ```
  # rescue ex : Ngtcp2::FlowControlError
  #   Log.warn { "Flow control blocked: #{ex.message}" }
  #   # Wait for window update from peer
  #   sleep 0.1.seconds
  #   retry
  # ```
  class FlowControlError < Error; end

  # Crypto/TLS errors.
  #
  # Raised when cryptographic operations fail:
  # - TLS handshake failures
  # - Decryption failures
  # - Crypto buffer exceeded
  #
  # These errors are usually fatal and require connection closure.
  #
  # ## Example
  #
  # ```
  # rescue ex : Ngtcp2::CryptoError
  #   Log.error { "Crypto error: #{ex.message}" }
  #   if ex.fatal?
  #     connection.destroy
  #   end
  # ```
  class CryptoError < Error; end

  # Protocol violation errors.
  #
  # Raised when QUIC protocol violations are detected:
  # - Malformed frames
  # - Invalid transport parameters
  # - Protocol errors
  #
  # These errors typically require sending a CONNECTION_CLOSE frame
  # with the appropriate error code.
  #
  # ## Example
  #
  # ```
  # rescue ex : Ngtcp2::ProtocolError
  #   Log.error { "Protocol violation: #{ex.message}" }
  #   transport_error = ex.quic_transport_error_code
  #   connection.close(transport_error)
  # ```
  class ProtocolError < Error; end

  # Inspects an ngtcp2 return *code* and raises a typed `Ngtcp2::Error` subclass if negative.
  #
  # Non-negative return codes indicate success and return `nil`. Negative codes are
  # mapped to `FlowControlError`, `StreamError`, `CryptoError`, `ProtocolError`, or
  # the base `Error` class.
  #
  # ```
  # Ngtcp2.check_error(0) # => nil
  #
  # begin
  #   Ngtcp2.check_error(-201, "Failed to configure connection")
  # rescue ex : Ngtcp2::Error
  #   puts ex.message
  # end
  # ```
  def self.check_error(code : Int32, message : String? = nil)
    return if code >= 0

    # Map to specific error types based on the error code
    lib_error = LibNgtcp2::LibError.from_value?(code)
    error_string = String.new(LibNgtcp2.ngtcp2_strerror(code))

    # Log the error before raising
    Log.error { "ngtcp2 error: #{error_string} (code=#{code}, lib_error=#{lib_error.inspect}, message=#{message.inspect})" }

    if lib_error
      case lib_error
      when .flow_control?, .stream_data_blocked?
        raise FlowControlError.new(code, message)
      when .stream_id_blocked?, .stream_in_use?, .stream_limit?, .stream_not_found?, .stream_state?, .stream_shut_wr?
        raise StreamError.new(code, message)
      when .crypto?, .decrypt?, .crypto_buffer_exceeded?
        raise CryptoError.new(code, message)
      when .proto?, .frame_encoding?, .transport_param?, .malformed_transport_param?
        raise ProtocolError.new(code, message)
      else
        raise Error.new(code, message)
      end
    else
      # Unknown error code, raise generic error
      raise Error.new(code, message)
    end
  end
end
