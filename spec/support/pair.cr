# A client and a server connected by an in-memory network with virtual time, so
# that specs are deterministic and never wait.
#
# The server is created like a real one: from the first packet of the client.
class Pair
  CLIENT_ADDRESS = Socket::IPAddress.new("127.0.0.1", 40_000)
  SERVER_ADDRESS = Socket::IPAddress.new("127.0.0.1", 4433)

  # A datagram on its way.
  record Datagram, data : Bytes, path : Ngtcp2::Path, ecn : Ngtcp2::ECN

  getter client : Ngtcp2::Connection
  getter! server : Ngtcp2::Connection
  getter buffer = Bytes.new(1452)
  property now = 1_000_000_000_u64
  property latency : Time::Span = 1.millisecond

  # Called with whether the client sent the datagram; drops it if it returns
  # true.
  property drop : (Bool, Bytes -> Bool)?
  # Rewrites the client's address, like a NAT.
  property nat : Socket::IPAddress?

  def initialize(client_callbacks = Ngtcp2::Callbacks.new, @server_callbacks = Ngtcp2::Callbacks.new,
                 client_tls = Fixtures.client_tls, @server_tls = Fixtures.server_tls,
                 client_params = Fixtures.params, @server_params = Fixtures.params,
                 client_settings = Ngtcp2::Settings.new, @server_settings = Ngtcp2::Settings.new,
                 server_name = "server.example", @scid = Ngtcp2::ConnectionID.random,
                 client_scid = Ngtcp2::ConnectionID.random, version = Ngtcp2::QUIC_V1,
                 ticket = nil, early_data = false, token = Bytes.empty, @reset_secret : Ngtcp2::TokenSecret? = nil,
                 @address_validated = false)
    @client = Ngtcp2::Connection.client(tls: client_tls, server_name: server_name,
      path: Ngtcp2::Path.new(CLIENT_ADDRESS, SERVER_ADDRESS), callbacks: client_callbacks,
      settings: client_settings, transport_params: client_params, version: version, scid: client_scid,
      ticket: ticket, early_data: early_data, token: token, timestamp: @now)
  end

  def self.connected(*args, **options) : Pair
    pair = new(*args, **options)
    pair.handshake
    pair
  end

  # Runs *block* with a connected pair, and frees it.
  def self.open(*args, **options, &)
    pair = connected(*args, **options)
    begin
      yield pair
    ensure
      pair.destroy
    end
  end

  def destroy : Nil
    client.destroy
    @server.try &.destroy
  end

  # Exchanges packets until both sides know that the handshake succeeded.
  def handshake : self
    settle { client.handshake_completed? && @server.try(&.handshake_completed?) }
    settle
    raise "Handshake did not complete" unless client.handshake_completed? && server.handshake_completed?
    self
  end

  # Exchanges packets until neither side has any left, or the block is true.
  # Waits for delayed acknowledgements, but not for idle timeouts.
  def settle(& : -> Bool?) : Nil
    200.times do
      return if yield
      next unless exchange == 0
      return unless (expiry = next_expiry) && expiry < now + 100_000_000
      fire_timers
    end
    raise "The connections never stop sending"
  end

  def settle : Nil
    settle { false }
  end

  # Lets both sides send what they have, and returns the number of packets.
  def exchange : Int32
    transmit(from_client: true) + (@server ? transmit(from_client: false) : 0)
  end

  # Lets one side send what it has.
  def transmit(*, from_client : Bool) : Int32
    count = 0
    sender = from_client ? client : server
    until sender.destroyed?
      result = sender.write_packet(buffer, now)
      break unless result.packet?
      count += 1
      deliver(from_client, datagram(sender, result))
      raise "Endless stream of packets" if count > 10_000
    end
    count
  end

  # Writes all of *data* to a stream, delivering packets as they get full.
  def send(sender : Ngtcp2::Connection, stream_id : Int64, data : Bytes, *, fin = false) : Nil
    until data.empty? && !fin
      result = sender.write_stream(buffer, stream_id, data, now, fin: fin)
      data += result.stream_bytes || 0
      deliver(sender.same?(client), datagram(sender, result)) if result.packet?
      return if result.fin?
      unless result.packet?
        raise "Cannot send: #{result.status}" unless result.status.idle? || result.status.stream_data_blocked?
        fire_timers if exchange == 0
      end
    end
  end

  # Copies the packet that *sender* just wrote.
  def datagram(sender : Ngtcp2::Connection, result : Ngtcp2::WriteResult) : Datagram
    Datagram.new(buffer[0, result.size].dup, sender.send_path, result.ecn)
  end

  def deliver(from_client : Bool, datagram : Datagram) : Nil
    @now += latency.total_nanoseconds.to_u64
    return if drop.try &.call(from_client, datagram.data)
    # The path as seen from the other side.
    path = Ngtcp2::Path.new(datagram.path.remote, datagram.path.local)
    if from_client
      nat.try { |address| path = Ngtcp2::Path.new(path.local, address) }
      server = @server ||= accept(datagram.data, path)
      server.read_packet(path, datagram.data, now, ecn: datagram.ecn)
    else
      path = Ngtcp2::Path.new(CLIENT_ADDRESS, path.remote) if nat
      client.read_packet(path, datagram.data, now, ecn: datagram.ecn)
    end
  end

  private def accept(packet : Bytes, path : Ngtcp2::Path) : Ngtcp2::Connection
    header = Ngtcp2::Packet.accept(packet) || raise "Not acceptable"
    Ngtcp2::Connection.server(tls: @server_tls, header: header, path: path, callbacks: @server_callbacks,
      settings: @server_settings, transport_params: @server_params, scid: @scid, reset_secret: @reset_secret,
      address_validated: @address_validated, timestamp: now)
  end

  # Moves time forward to the next timer of either side, and handles it.
  def fire_timers : Nil
    expiry = next_expiry || raise "No timers"
    @now = Math.max(now, expiry)
    alive.each do |connection|
      connection.handle_expiry(now) if connection.expiry.try &.<=(now)
    end
  end

  private def next_expiry : UInt64?
    alive.compact_map(&.expiry).min?
  end

  private def alive : Array(Ngtcp2::Connection)
    [client, @server].compact.reject(&.destroyed?)
  end
end
