# The client side of the interoperability test:
#
#     interop_client HOST PORT CA_CERTIFICATE SERVER_NAME
#
# Expects a server that follows tools/support/interop.cr. Every check prints a
# line; the first that fails ends the program with an error.
require "./support/endpoint"
require "./support/interop"

class InteropClient
  STREAMS     =       4
  STREAM_SIZE = 500_000

  class Failure < Exception
  end

  getter received = Hash(Int64, IO::Memory).new { |hash, id| hash[id] = IO::Memory.new }
  getter finished = Set(Int64).new
  getter closed = {} of Int64 => {UInt64?, UInt64?}
  getter stopped = {} of Int64 => UInt64
  getter datagrams = [] of Bytes
  getter tickets = [] of Ngtcp2::SessionTicket
  getter tokens = [] of Bytes
  getter offered = [] of UInt32
  getter validated = [] of Ngtcp2::PathValidationResult

  @local : Socket::IPAddress

  def initialize(@remote : Socket::IPAddress, @authority : String, @server_name : String)
    @local = Socket::IPAddress.new(@remote.address, 0)
  end

  private def callbacks : Ngtcp2::Callbacks
    callbacks = Ngtcp2::Callbacks.new
    callbacks.on_stream_data do |connection, id, data, fin|
      connection.extend_max_offset(data.size)
      connection.extend_max_stream_offset(id, data.size) unless fin
      received[id].write(data)
      finished << id if fin
    end
    callbacks.on_stream_close { |_, id, receiving, sending| closed[id] = {receiving, sending} }
    callbacks.on_stop_sending { |_, id, code| stopped[id] = code }
    callbacks.on_datagram { |_, data| datagrams << data.dup }
    callbacks.on_session_ticket { |_, ticket| tickets << ticket }
    callbacks.on_new_token { |_, token| tokens << token.dup }
    callbacks.on_version_negotiation { |_, versions| offered.concat(versions) }
    callbacks.on_path_validation { |_, _, result| validated << result }
    callbacks
  end

  private def tls : Ngtcp2::ClientTLS
    context = OpenSSL::SSL::Context::Client.new
    context.ca_certificates = @authority
    Ngtcp2::ClientTLS.new(context, alpn: Interop::ALPN)
  end

  # Runs the block with a connection and closes it.
  private def connect(description : String, *, server_name = @server_name, version = Ngtcp2::QUIC_V1, ticket = nil, early_data = false,
                      token = Bytes.empty, &) : Nil
    {received, finished, closed, stopped, datagrams, validated}.each(&.clear)
    endpoint = Endpoint.new(@local, callbacks)
    begin
      state = endpoint.connect(tls: tls, server_name: server_name, version: version, ticket: ticket, early_data: early_data, token: token,
        path: Ngtcp2::Path.new(endpoint.address, @remote), transport_params: Endpoint.params)
      yield endpoint, state
      unless state.over?
        state.close = Ngtcp2::CloseInfo.application(0, "done")
        endpoint.run { state.over? }
      end
    ensure
      endpoint.close
    end
    puts "ok #{description}"
  end

  private def check(actual, expected, what : String) : Nil
    raise Failure.new("#{what}: expected #{expected.inspect}, got #{actual.inspect}") unless actual == expected
  end

  private def wait(endpoint, state, & : -> Bool) : Nil
    endpoint.run { state.over? || yield }
    raise Failure.new("connection failed", cause: state.error) if state.over?
  end

  # Sends *data* to be echoed on a new stream.
  private def echo(state, data : Bytes) : Int64
    id = state.connection.open_bidi_stream
    state.send(id, Bytes[Interop::ECHO])
    state.send(id, data, fin: true)
    id
  end

  private def command(state, command : UInt8, *, fin = true) : Int64
    id = state.connection.open_bidi_stream
    state.send(id, Bytes[command], fin: fin)
    id
  end

  private def check_echo(id : Int64, data : Bytes) : Nil
    raise Failure.new("stream #{id}: the echo differs") unless received[id].to_slice == data
  end

  def run : Nil
    transfers
    versions
    control
    close
    resumption
    migration
    verification
  end

  private def transfers : Nil
    connect("transfers #{STREAMS} streams of #{STREAM_SIZE} bytes, and updates keys") do |endpoint, state|
      wait(endpoint, state) { state.connection.handshake_completed? }
      check(state.connection.alpn, Interop::ALPN.first, "protocol")
      check(state.connection.peer_certificate.nil?, false, "missing certificate")
      payloads = Array.new(STREAMS) { |index| Interop.payload(STREAM_SIZE, index) }
      ids = payloads.map { |payload| echo(state, payload) }
      wait(endpoint, state) { ids.any? { |id| received[id].size > 100_000 } }
      state.connection.initiate_key_update
      wait(endpoint, state) { ids.all?(&.in?(finished)) }
      ids.zip(payloads) { |id, payload| check_echo(id, payload) }
      wait(endpoint, state) { !tickets.empty? }
    end
  end

  private def versions : Nil
    connect("speaks QUIC version 2", version: Ngtcp2::QUIC_V2) do |endpoint, state|
      id = nil
      wait(endpoint, state) do
        id ||= echo(state, "two".to_slice) if state.connection.handshake_completed?
        finished.size == 1
      end
      check(received[id.as(Int64)].to_s, "two", "echo")
      check(state.connection.version, Ngtcp2::QUIC_V2, "version")
    end

    connect("is told the versions of the server", version: 0x1a2a3a4a_u32) do |endpoint, state|
      endpoint.run { state.over? }
      check(state.error.class, Ngtcp2::VersionNegotiationError, "error")
      check(offered.includes?(Ngtcp2::QUIC_V1), true, "version 1 offered")
    end
  end

  private def control : Nil
    connect("handles RESET_STREAM, STOP_SENDING and DATAGRAM") do |endpoint, state|
      wait(endpoint, state) { state.connection.handshake_completed? }
      reset = command(state, Interop::RESET)
      wait(endpoint, state) { closed.has_key?(reset) }
      check(closed[reset][0], Interop::RESET_CODE, "code of RESET_STREAM")

      stop = command(state, Interop::STOP, fin: false)
      wait(endpoint, state) { stopped.has_key?(stop) }
      check(stopped[stop], Interop::STOP_CODE, "code of STOP_SENDING")

      state.datagrams << "unreliable".to_slice
      wait(endpoint, state) { !datagrams.empty? }
      check(String.new(datagrams.first), "unreliable", "datagram")
    end
  end

  private def close : Nil
    connect("is told why the server closed the connection") do |endpoint, state|
      wait(endpoint, state) { state.connection.handshake_completed? }
      command(state, Interop::CLOSE)
      endpoint.run { state.over? }
      close = state.connection.remote_close || raise Failure.new("no CONNECTION_CLOSE", cause: state.error)
      check({close.type, close.error_code, close.reason_string}, {Ngtcp2::CloseType::Application, Interop::CLOSE_CODE, Interop::CLOSE_REASON}, "close")
    end
  end

  private def resumption : Nil
    connect("resumes the session with early data", ticket: tickets.last, early_data: true, token: tokens.last? || Bytes.empty) do |endpoint, state|
      id = echo(state, "early".to_slice)
      wait(endpoint, state) { finished.includes?(id) && state.connection.handshake_completed? }
      check(received[id].to_s, "early", "echo")
      check(state.connection.session_resumed?, true, "resumed")
      check(state.connection.early_data_status, Ngtcp2::EarlyDataStatus::Accepted, "early data")
    end
  end

  private def migration : Nil
    connect("migrates to another port") do |endpoint, state|
      confirmed = false
      wait(endpoint, state) { state.connection.handshake_completed? }
      # Needs the server's spare connection IDs, which arrive after the handshake.
      id = echo(state, "before".to_slice)
      wait(endpoint, state) { finished.includes?(id) }
      address = endpoint.bind(@local)
      state.connection.migrate(Ngtcp2::Path.new(address, @remote))
      wait(endpoint, state) { confirmed ||= !validated.empty? }
      check(validated, [Ngtcp2::PathValidationResult::Success], "validation")
      check(state.connection.path.local, address, "local address")
      payload = Interop.payload(100_000, 5)
      id = echo(state, payload)
      wait(endpoint, state) { finished.includes?(id) }
      check_echo(id, payload)
    end
  end

  private def verification : Nil
    connect("refuses a certificate for another name", server_name: "other.example") do |endpoint, state|
      endpoint.run { state.over? }
      check(state.error.class, Ngtcp2::CertificateError, "error")
    end
  end
end

abort "usage: interop_client HOST PORT CA_CERTIFICATE SERVER_NAME" unless ARGV.size == 4
begin
  InteropClient.new(Socket::IPAddress.new(ARGV[0], ARGV[1].to_i), ARGV[2], ARGV[3]).run
rescue error : InteropClient::Failure
  abort "FAILED #{error.message} #{error.cause.try(&.inspect)}"
end
puts "PASSED"
