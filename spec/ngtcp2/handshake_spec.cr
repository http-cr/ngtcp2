require "file_utils"
require "../spec_helper"

private module HandshakeSpecHelper
  record CertBundle, dir : String, cert_path : String, key_path : String

  @@cert_bundle : CertBundle? = nil

  def self.cert_bundle : CertBundle
    @@cert_bundle ||= begin
      dir = File.join(Dir.tempdir, "ngtcp2-handshake-spec-#{Process.pid}-#{Random::Secure.hex(6)}")
      Dir.mkdir_p(dir)
      at_exit { FileUtils.rm_rf(dir) if Dir.exists?(dir) }

      cert_path = File.join(dir, "cert.pem")
      key_path = File.join(dir, "key.pem")

      stderr = IO::Memory.new
      status = Process.run(
        "openssl",
        [
          "req", "-x509",
          "-newkey", "ec",
          "-pkeyopt", "ec_paramgen_curve:prime256v1",
          "-keyout", key_path,
          "-out", cert_path,
          "-days", "1",
          "-nodes",
          "-subj", "/CN=localhost",
        ],
        error: stderr
      )
      raise "openssl failed to generate ephemeral cert: #{stderr}" unless status.success?

      CertBundle.new(dir, cert_path, key_path)
    end
  end

  def self.default_transport_params : Ngtcp2::TransportParams
    Ngtcp2::TransportParams.new
      .max_idle_timeout(30.seconds)
      .max_data(1_048_576_u64)
      .max_stream_data_bidi_local(262_144_u64)
      .max_stream_data_bidi_remote(262_144_u64)
      .max_stream_data_uni(262_144_u64)
      .max_streams_bidi(16_u64)
      .max_streams_uni(16_u64)
  end

  def self.pump(
    sender : Ngtcp2::Connection,
    sender_path : Ngtcp2::PathStorage,
    receiver : Ngtcp2::Connection,
    receiver_path : Ngtcp2::PathStorage,
    ts : UInt64,
    buf : Bytes,
  ) : Int32
    packets = 0
    loop do
      written = sender.write_packet(sender_path, buf, ts)
      break if written <= 0

      err = receiver.read_packet(receiver_path, buf[0, written], ts)
      Ngtcp2.check_error(err, "read_packet failed") if err < 0
      packets += 1
    end
    packets
  end
end

describe "Ngtcp2 QUIC TLS 1.3 handshake and bidirectional streams" do
  it "completes an in-memory TLS 1.3 handshake and exchanges bidirectional stream data" do
    bundle = HandshakeSpecHelper.cert_bundle

    client_addr = Socket::IPAddress.new("127.0.0.1", 40000)
    server_addr = Socket::IPAddress.new("127.0.0.1", 4433)
    client_path = Ngtcp2::PathStorage.new(client_addr, server_addr)
    server_path = Ngtcp2::PathStorage.new(server_addr, client_addr)

    ts = 1_000_000_000_u64

    client_handshake_completed = false
    server_handshake_completed = false
    server_received_stream_id = -1_i64
    server_received_fin = false
    server_received_data = IO::Memory.new
    client_received_stream_id = -1_i64
    client_received_fin = false
    client_received_data = IO::Memory.new

    client_callbacks = Ngtcp2::Callbacks.new(:client)
      .on_handshake_completed do |_conn|
        client_handshake_completed = true
      end
      .on_recv_stream_data do |conn, flags, stream_id, _offset, data, _user_data|
        client_received_stream_id = stream_id
        client_received_data.write(data)
        client_received_fin = true if (flags & 0x01_u32) != 0
        conn.extend_max_offset(data.size.to_u64) if data.size > 0
      end

    server_callbacks = Ngtcp2::Callbacks.new(:server)
      .on_handshake_completed do |_conn|
        server_handshake_completed = true
      end
      .on_recv_stream_data do |conn, flags, stream_id, _offset, data, _user_data|
        server_received_stream_id = stream_id
        server_received_data.write(data)
        server_received_fin = true if (flags & 0x01_u32) != 0
        conn.extend_max_offset(data.size.to_u64) if data.size > 0
      end

    client_dcid = Ngtcp2::ConnectionID.random(16)
    client_scid = Ngtcp2::ConnectionID.random(16)
    server_scid = Ngtcp2::ConnectionID.random(16)

    client_settings = Ngtcp2::Settings.new.initial_timestamp(ts)
    server_settings = Ngtcp2::Settings.new.initial_timestamp(ts)

    client_params = HandshakeSpecHelper.default_transport_params
    server_params = HandshakeSpecHelper.default_transport_params.original_dcid(client_dcid)

    client_ssl_ctx = OpenSSL::SSL::Context::Client.new
    client_ssl_ctx.verify_mode = OpenSSL::SSL::VerifyMode::NONE
    client_ssl_ctx.alpn_protocols = ["hq-interop"]

    server_ssl_ctx = OpenSSL::SSL::Context::Server.new
    server_ssl_ctx.certificate_chain = bundle.cert_path
    server_ssl_ctx.private_key = bundle.key_path
    server_ssl_ctx.alpn_protocol = "hq-interop"

    client_crypto = Ngtcp2::CryptoContext.client(client_ssl_ctx, hostname: "localhost")
    server_crypto = Ngtcp2::CryptoContext.server(server_ssl_ctx)

    client_conn = Ngtcp2::Connection.client_new(
      dcid: client_dcid,
      scid: client_scid,
      path: client_path.path,
      version: Ngtcp2::LibNgtcp2::NGTCP2_PROTO_VER_V1,
      callbacks: client_callbacks,
      settings: client_settings,
      transport_params: client_params,
    )
    server_conn = Ngtcp2::Connection.server_new(
      dcid: client_scid,
      scid: server_scid,
      path: server_path.path,
      version: Ngtcp2::LibNgtcp2::NGTCP2_PROTO_VER_V1,
      callbacks: server_callbacks,
      settings: server_settings,
      transport_params: server_params,
    )

    begin
      client_crypto.connection_handle = client_conn.to_unsafe.as(Pointer(Void))
      client_conn.tls_native_handle = client_crypto.to_unsafe

      server_crypto.connection_handle = server_conn.to_unsafe.as(Pointer(Void))
      server_conn.tls_native_handle = server_crypto.to_unsafe

      buf = Bytes.new(1500)

      # Drive the TLS 1.3 QUIC handshake to completion
      20.times do
        ts += 1_000_000_u64
        sent_c = HandshakeSpecHelper.pump(client_conn, client_path, server_conn, server_path, ts, buf)
        ts += 1_000_000_u64
        sent_s = HandshakeSpecHelper.pump(server_conn, server_path, client_conn, client_path, ts, buf)
        break if client_conn.handshake_completed? && server_conn.handshake_completed? && sent_c == 0 && sent_s == 0
      end

      client_conn.handshake_completed?.should be_true
      server_conn.handshake_completed?.should be_true
      client_handshake_completed.should be_true
      server_handshake_completed.should be_true
      client_conn.negotiated_version.should eq(Ngtcp2::LibNgtcp2::NGTCP2_PROTO_VER_V1)
      server_conn.negotiated_version.should eq(Ngtcp2::LibNgtcp2::NGTCP2_PROTO_VER_V1)

      # Client opens a bidirectional stream and sends request payload with FIN
      stream = client_conn.open_bidi_stream
      request_payload = "ping from client"
      request_vecs = Ngtcp2::Vec.from_slices([request_payload.to_slice])

      ts += 1_000_000_u64
      written, data_written = stream.write(
        client_path,
        buf,
        request_vecs,
        Ngtcp2::LibNgtcp2::NGTCP2_WRITE_STREAM_FLAG_FIN,
        ts,
      )
      written.should be > 0
      data_written.should eq(request_payload.bytesize)

      err = server_conn.read_packet(server_path, buf[0, written], ts)
      err.should eq(0)

      server_received_stream_id.should eq(stream.stream_id)
      server_received_data.to_s.should eq(request_payload)
      server_received_fin.should be_true

      # Server responds on the same bidirectional stream with FIN
      response_payload = "pong from server"
      response_vecs = Ngtcp2::Vec.from_slices([response_payload.to_slice])

      ts += 1_000_000_u64
      written, data_written = server_conn.write_stream(
        server_path,
        buf,
        server_received_stream_id,
        response_vecs,
        Ngtcp2::LibNgtcp2::NGTCP2_WRITE_STREAM_FLAG_FIN,
        ts,
      )
      written.should be > 0
      data_written.should eq(response_payload.bytesize)

      err = client_conn.read_packet(client_path, buf[0, written], ts)
      err.should eq(0)

      client_received_stream_id.should eq(stream.stream_id)
      client_received_data.to_s.should eq(response_payload)
      client_received_fin.should be_true
    ensure
      client_conn.destroy
      server_conn.destroy
      client_crypto.destroy
      server_crypto.destroy
    end
  end
end
