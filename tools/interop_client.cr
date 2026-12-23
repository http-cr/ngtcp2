require "socket"
require "../src/ngtcp2"

# Standalone Crystal QUIC interop client (ALPN: hq-interop).
#
# Usage:
#   crystal run tools/interop_client.cr -- [host] [port] [path]
#
# Defaults: host=127.0.0.1, port=4433, path=/

host = ARGV[0]? || "127.0.0.1"
port = (ARGV[1]? || "4433").to_i
request_path = ARGV[2]? || "/"

addrinfo = Socket::Addrinfo.udp(host, port).first
remote_addr = addrinfo.ip_address

socket = UDPSocket.new(remote_addr.family)
socket.connect(remote_addr)
socket.read_timeout = 100.milliseconds
local_addr = socket.local_address

start_time = Time.instant
now_ns = -> : UInt64 {
  (Time.instant - start_time).total_nanoseconds.to_u64 + 1_000_000_u64
}

handshake_done = false
request_sent = false
response_done = false
request_stream_id = -1_i64
response_io = IO::Memory.new

callbacks = Ngtcp2::Callbacks.new(:client)
  .on_handshake_completed do |_conn|
    handshake_done = true
  end
  .on_recv_stream_data do |conn, flags, stream_id, _offset, data, _user_data|
    response_io.write(data)
    if data.size > 0
      conn.extend_max_offset(data.size.to_u64)
      Ngtcp2::Stream.new(conn, stream_id).extend_max_offset(data.size.to_u64)
    end
    if (flags & 0x01_u32) != 0
      response_done = true
    end
  end
  .on_stream_close do |_conn, _flags, stream_id, _app_error_code, _user_data|
    if stream_id == request_stream_id
      response_done = true
    end
  end

dcid = Ngtcp2::ConnectionID.random(16)
scid = Ngtcp2::ConnectionID.random(16)
path = Ngtcp2::PathStorage.new(local_addr, remote_addr)

settings = Ngtcp2::Settings.new
  .initial_timestamp(now_ns.call)
  .max_tx_udp_payload_size(1200)

params = Ngtcp2::TransportParams.new
  .max_idle_timeout(10.seconds)
  .max_data(1_048_576_u64)
  .max_stream_data_bidi_local(262_144_u64)
  .max_stream_data_bidi_remote(262_144_u64)
  .max_stream_data_uni(262_144_u64)
  .max_streams_bidi(16_u64)
  .max_streams_uni(16_u64)

ssl_ctx = OpenSSL::SSL::Context::Client.new
ssl_ctx.verify_mode = OpenSSL::SSL::VerifyMode::NONE
ssl_ctx.alpn_protocols = ["hq-interop"]

crypto_ctx = Ngtcp2::CryptoContext.client(ssl_ctx, hostname: host)

conn = Ngtcp2::Connection.client_new(
  dcid: dcid,
  scid: scid,
  path: path.path,
  version: Ngtcp2::LibNgtcp2::NGTCP2_PROTO_VER_V1,
  callbacks: callbacks,
  settings: settings,
  transport_params: params,
)

exit_code = 1

begin
  crypto_ctx.connection_handle = conn.to_unsafe.as(Pointer(Void))
  conn.tls_native_handle = crypto_ctx.to_unsafe

  tx_buf = Bytes.new(1500)
  rx_buf = Bytes.new(65536)
  request_bytes = "GET #{request_path}\r\n".to_slice
  deadline = start_time + 10.seconds

  flush_packets = -> {
    ts = now_ns.call
    if handshake_done && !request_sent
      stream = conn.open_bidi_stream
      request_stream_id = stream.stream_id
      vecs = Ngtcp2::Vec.from_slices([request_bytes])
      written, data_written = stream.write(
        path,
        tx_buf,
        vecs,
        Ngtcp2::LibNgtcp2::NGTCP2_WRITE_STREAM_FLAG_FIN,
        ts,
      )
      if written > 0
        socket.send(tx_buf[0, written])
        request_sent = data_written == request_bytes.size
      elsif written < 0 && written != Ngtcp2::LibNgtcp2::LibError::WriteMore.value
        Ngtcp2.check_error(written, "write_stream failed")
      end
    end

    loop do
      written = conn.write_packet(path, tx_buf, now_ns.call)
      break if written == 0
      if written < 0
        break if written == Ngtcp2::LibNgtcp2::LibError::WriteMore.value
        Ngtcp2.check_error(written, "write_packet failed")
      end
      socket.send(tx_buf[0, written])
    end
  }

  flush_packets.call

  until response_done
    if Time.instant >= deadline
      STDERR.puts "Timed out waiting for QUIC response from #{host}:#{port}"
      break
    end

    begin
      bytes_read = socket.read(rx_buf)
      if bytes_read > 0
        err = conn.read_packet(path, rx_buf[0, bytes_read], now_ns.call)
        if err == Ngtcp2::LibNgtcp2::LibError::Draining.value || err == Ngtcp2::LibNgtcp2::LibError::Closing.value
          break
        elsif err < 0
          Ngtcp2.check_error(err, "read_packet failed")
        end
      end
    rescue IO::TimeoutError
      ts = now_ns.call
      if ts >= conn.expiry
        conn.handle_expiry(ts)
      end
    end

    flush_packets.call
  end

  if response_done
    # Send graceful CONNECTION_CLOSE (NO_ERROR)
    ccerr = Ngtcp2::ConnectionCloseError.new.set_application_error(0_u64)
    closed = conn.write_connection_close(path, tx_buf, ccerr, now_ns.call)
    socket.send(tx_buf[0, closed]) if closed > 0

    body = response_io.to_s
    puts "QUIC interop succeeded: received #{body.bytesize} bytes from #{host}:#{port}"
    puts body unless body.empty?
    exit_code = 0
  end
rescue ex
  STDERR.puts "QUIC interop error: #{ex.class}: #{ex.message}"
  exit_code = 1
ensure
  conn.destroy
  crypto_ctx.destroy
  socket.close
end

exit exit_code
