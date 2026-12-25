module Fixtures
  DIRECTORY = "#{__DIR__}/../fixtures"
  ALPN      = {"spec"}

  # Issued by the CA for server.example, *.wild.example, www*.partial.example, bücher.example,
  # 127.0.0.1 and ::1.
  def self.server_context(name = "server") : OpenSSL::SSL::Context::Server
    context = OpenSSL::SSL::Context::Server.new
    context.certificate_chain = "#{DIRECTORY}/#{name}.crt"
    context.private_key = "#{DIRECTORY}/#{name}.key"
    context
  end

  # Trusts the CA, in addition to those of the system.
  def self.client_context : OpenSSL::SSL::Context::Client
    context = OpenSSL::SSL::Context::Client.new
    context.ca_certificates = "#{DIRECTORY}/ca.crt"
    context
  end

  def self.client_tls(alpn = ALPN, verifier = nil) : Ngtcp2::ClientTLS
    Ngtcp2::ClientTLS.new(client_context, alpn: alpn, verifier: verifier)
  end

  def self.server_tls(alpn = ALPN, early_data = false) : Ngtcp2::ServerTLS
    Ngtcp2::ServerTLS.new(server_context, alpn: alpn, early_data: early_data)
  end

  def self.params : Ngtcp2::TransportParams
    params = Ngtcp2::TransportParams.new
    params.initial_max_data = 1_048_576
    params.initial_max_stream_data_bidi_local = 262_144
    params.initial_max_stream_data_bidi_remote = 262_144
    params.initial_max_stream_data_uni = 262_144
    params.initial_max_streams_bidi = 16
    params.initial_max_streams_uni = 16
    params.max_idle_timeout = 30.seconds
    params.max_datagram_frame_size = 65_535
    params.active_connection_id_limit = 8
    params
  end

  # The DER encoding of a certificate, taken from the PEM file.
  def self.der(name : String) : Bytes
    pem = File.read("#{DIRECTORY}/#{name}.crt")
    Base64.decode(pem.lines.reject(&.starts_with?("-----")).join)
  end
end
