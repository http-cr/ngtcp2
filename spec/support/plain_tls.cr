lib LibPlainTLS
  CTRL_SET_MSG_CALLBACK_ARG = 16
  HANDSHAKE                 = 22

  fun set_msg_callback = SSL_set_msg_callback(ssl : LibSSL::SSL, cb : LibC::Int, LibC::Int, LibC::Int, UInt8*, LibC::SizeT, LibSSL::SSL, Void* -> Void)
  fun bio_s_mem = BIO_s_mem : LibCrypto::BioMethod*
  fun bio_write = BIO_write(b : LibCrypto::Bio*, data : UInt8*, dlen : LibC::Int) : LibC::Int
  fun do_handshake = SSL_do_handshake(s : LibSSL::SSL) : LibC::Int
  fun get_rbio = SSL_get_rbio(s : LibSSL::SSL) : LibCrypto::Bio*
end

# One end of TLS 1.3 without QUIC, and therefore without its extension. Shows
# the handshake messages it writes, which are encrypted on the wire.
class PlainTLS
  @ssl : LibSSL::SSL

  def initialize(@context : OpenSSL::SSL::Context, *, server : Bool)
    @ssl = LibSSL.ssl_new(@context)
    LibSSL.ssl_set_bio(@ssl, LibCrypto.BIO_new(LibPlainTLS.bio_s_mem), LibCrypto.BIO_new(LibPlainTLS.bio_s_mem))
    LibSSL.ssl_ctrl(@ssl, Ngtcp2::LibOpenSSLExt::CTRL_SET_MIN_PROTO_VERSION, Ngtcp2::LibOpenSSLExt::TLS1_3_VERSION, nil)
    server ? Ngtcp2::LibOpenSSLExt.set_accept_state(@ssl) : Ngtcp2::LibOpenSSLExt.set_connect_state(@ssl)
  end

  # Reads the handshake messages of the other end, and returns the answers.
  def exchange(messages : Array(Bytes)) : Array(Bytes)
    messages.each do |message|
      record = IO::Memory.new
      record.write_byte(LibPlainTLS::HANDSHAKE.to_u8)
      record.write_bytes(0x0301_u16, IO::ByteFormat::BigEndian)
      record.write_bytes(message.size.to_u16, IO::ByteFormat::BigEndian)
      record.write(message)
      LibPlainTLS.bio_write(LibPlainTLS.get_rbio(@ssl), record.to_slice, record.size)
    end
    PlainTLS.capture(@ssl) { LibPlainTLS.do_handshake(@ssl) }
  end

  def free : Nil
    LibSSL.ssl_free(@ssl)
  end

  # Collects the handshake messages that *ssl* writes in the block.
  def self.capture(ssl : LibSSL::SSL, &) : Array(Bytes)
    messages = [] of Bytes
    box = Box.box(messages)
    LibSSL.ssl_ctrl(ssl, LibPlainTLS::CTRL_SET_MSG_CALLBACK_ARG, 0, box)
    LibPlainTLS.set_msg_callback(ssl, ->(write : LibC::Int, _version : LibC::Int, type : LibC::Int, data : UInt8*, size : LibC::SizeT, _ssl : LibSSL::SSL, arg : Void*) {
      Box(Array(Bytes)).unbox(arg) << Bytes.new(data, size).dup if write == 1 && type == LibPlainTLS::HANDSHAKE
      nil
    })
    yield
    LibPlainTLS.set_msg_callback(ssl, Proc(LibC::Int, LibC::Int, LibC::Int, UInt8*, LibC::SizeT, LibSSL::SSL, Void*, Void).new(Pointer(Void).null, Pointer(Void).null))
    messages
  end
end

class Ngtcp2::Connection
  # Processes a TLS message that did not come in a packet.
  def receive_message(level : EncryptionLevel, message : Bytes) : Nil
    status = call(exclusive: true) do |conn|
      LibNgtcp2Crypto.recv_crypto_data_cb(conn, level, 0, message, message.size, @native.ref.as(Void*))
    end
    check(status) if status
  end
end
