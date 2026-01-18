require "openssl"

# Extensions to Crystal's OpenSSL::SSL::Context for QUIC/ngtcp2
class OpenSSL::SSL::Context
  # Set multiple ALPN protocols (e.g., ["h3", "h3-29"])
  #
  # The protocols are encoded in wire format as specified by RFC 7301:
  # a vector of non-empty, 8-bit length-prefixed, byte strings.
  #
  # Example:
  # ```
  # ctx = OpenSSL::SSL::Context::Client.new
  # ctx.alpn_protocols = ["h3", "http/1.1"]
  # ```
  #
  # This sets the client's ALPN preference list for protocol negotiation.
  def alpn_protocols=(protocols : Array(String))
    # Build ALPN protocol list in wire format
    # Format: [len1][proto1][len2][proto2]...
    alpn_data = IO::Memory.new
    protocols.each do |proto|
      alpn_data.write_byte(proto.bytesize.to_u8)
      alpn_data.write(proto.to_slice)
    end

    buffer = alpn_data.to_slice
    result = LibSSL.ssl_ctx_set_alpn_protos(to_unsafe, buffer, buffer.size)
    raise OpenSSL::Error.new("SSL_CTX_set_alpn_protos") if result != 0
  end
end
