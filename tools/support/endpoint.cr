require "socket"
require "../../src/ngtcp2"

# A UDP endpoint for the tools: one loop on one fiber that reads, writes and
# keeps the timers of any number of connections. Not a model for production; it
# is as simple as it can be while still doing Retry, version negotiation,
# stateless resets, early data and migration.
class Endpoint
  # The size of connection IDs, without which short headers cannot be decoded.
  CID_SIZE = 16

  # The data that a stream still has to send.
  class Outgoing
    property? fin = false
    @chunks = Deque(Bytes).new

    def push(data : Bytes) : Nil
      @chunks.push(data) unless data.empty?
    end

    def next_chunks : Array(Bytes)
      @chunks.first(Ngtcp2::Connection::MAX_CHUNKS)
    end

    # Drops the first *size* bytes, which were taken.
    def advance(size : Int32) : Nil
      while size > 0
        chunk = @chunks.shift
        @chunks.unshift(chunk + size) if chunk.size > size
        size -= chunk.size
      end
    end

    # Whether the stream ends after `#next_chunks`.
    def ends? : Bool
      fin? && @chunks.size <= Ngtcp2::Connection::MAX_CHUNKS
    end

    # Whether nothing is left to do for now, after *taken* bytes were.
    def idle?(taken : Int32?) : Bool
      !taken.nil? && @chunks.empty? && !fin?
    end
  end

  # What the tools need to know about a connection.
  class State
    getter connection : Ngtcp2::Connection
    getter outgoing = {} of Int64 => Outgoing
    getter datagrams = Deque(Bytes).new
    # The time to send the CONNECTION_CLOSE with this content.
    property close : Ngtcp2::CloseInfo?
    # Why the connection is over.
    property error : Exception?
    property? over = false

    def initialize(@connection)
    end

    # Queues *data* for a stream, after what is queued already. It must not be
    # changed afterwards.
    def send(stream_id : Int64, data : Bytes, *, fin = false) : Nil
      stream = outgoing[stream_id] ||= Outgoing.new
      stream.push(data)
      stream.fin = fin
    end
  end

  getter address : Socket::IPAddress
  getter states = {} of Ngtcp2::Connection => State
  getter retries = 0
  getter negotiations = 0

  @routes = {} of Ngtcp2::ConnectionID => State
  @sockets = {} of Socket::IPAddress => UDPSocket
  @packets = Channel({Ngtcp2::Path, Bytes}).new(256)
  @buffer = Bytes.new(1452)
  @secret = Ngtcp2::TokenSecret.random

  # Serves connections with *tls* if given, and *callbacks*, which are extended.
  def initialize(address : Socket::IPAddress, @callbacks : Ngtcp2::Callbacks, @tls : Ngtcp2::ServerTLS? = nil, @retry = false,
                 &@accepted : State ->)
    @address = bind(address)
    @callbacks.on_new_connection_id do |connection, size|
      scid = Ngtcp2::ConnectionID.random(size)
      @routes[scid] = states[connection]
      {scid, @secret.stateless_reset_token(scid)}
    end
    @callbacks.on_connection_id_removed { |_, scid| @routes.delete(scid) }
  end

  def self.new(address, callbacks)
    new(address, callbacks) { }
  end

  # Opens another socket, and returns its address.
  def bind(address : Socket::IPAddress) : Socket::IPAddress
    socket = UDPSocket.new(address.family)
    socket.bind(address)
    address = socket.local_address
    @sockets[address] = socket
    spawn do
      buffer = Bytes.new(65_536)
      loop do
        size, remote = socket.receive(buffer)
        @packets.send({Ngtcp2::Path.new(address, remote), buffer[0, size].dup})
      end
    rescue IO::Error | Channel::ClosedError
      # The endpoint was closed.
    end
    address
  end

  def close : Nil
    @packets.close
    @sockets.each_value(&.close)
    states.each_key(&.destroy)
  end

  # Connects from this endpoint. Early data has to be queued before `#run`.
  def connect(**arguments) : State
    scid = Ngtcp2::ConnectionID.random(CID_SIZE)
    add(Ngtcp2::Connection.client(**arguments, scid: scid, callbacks: @callbacks), scid)
  end

  private def add(connection, scid) : State
    state = State.new(connection)
    states[connection] = state
    @routes[scid] = state
    state
  end

  # Processes packets and timers until the block is true.
  def run(limit : Time::Span = 30.seconds, & : -> Bool) : Nil
    deadline = Time.instant + limit
    loop do
      states.values.each { |state| flush(state) }
      return if yield
      left = deadline - Time.instant
      raise "Nothing happened within #{limit}" unless left.positive?

      select
      when packet = @packets.receive
        receive(*packet)
        # Acknowledge many packets at once.
        while packet = pending
          receive(*packet)
        end
      when timeout(Math.min(left, next_timer))
      end
      fire_timers
    end
  end

  private def pending : {Ngtcp2::Path, Bytes}?
    select
    when packet = @packets.receive
      packet
    else
      nil
    end
  end

  private def next_timer : Time::Span
    now = Ngtcp2.timestamp
    states.each_value.reject(&.over?).compact_map(&.connection.expiry).min?.try do |expiry|
      return expiry > now ? (expiry - now).nanoseconds : Time::Span.zero
    end
    1.second
  end

  private def fire_timers : Nil
    now = Ngtcp2.timestamp
    states.values.each do |state|
      next if state.over? || !state.connection.expiry.try(&.<=(now))
      attempt(state, &.handle_expiry(now))
    end
  end

  private def receive(path : Ngtcp2::Path, packet : Bytes) : Nil
    return unless ids = Ngtcp2::Packet.decode_version_cid(packet, CID_SIZE)
    if state = @routes[Ngtcp2::ConnectionID.new(ids.dcid)]?
      attempt(state, &.read_packet(path, packet)) unless state.over?
    elsif @tls && ids.negotiation_required?
      @negotiations += 1
      reply(path, Ngtcp2::Packet.write_version_negotiation(@buffer, ids))
    elsif (tls = @tls) && (header = Ngtcp2::Packet.accept(packet))
      accept(tls, header, path, packet)
    end
  end

  private def accept(tls, header, path, packet) : Nil
    if @retry && header.token.empty?
      @retries += 1
      scid = Ngtcp2::ConnectionID.random(CID_SIZE)
      token = @secret.retry_token(header.version, path.remote, scid, header.dcid)
      return reply(path, Ngtcp2::Packet.write_retry(@buffer, header, scid, token))
    end
    original = @secret.verify_retry_token(header.token, header.version, path.remote, header.dcid) if @retry
    raise "Invalid Retry token" if @retry && !original

    scid = Ngtcp2::ConnectionID.random(CID_SIZE)
    connection = Ngtcp2::Connection.server(tls: tls, header: header, path: path, callbacks: @callbacks, transport_params: self.class.params,
      scid: scid, retry_original_dcid: original, reset_secret: @secret)
    state = add(connection, scid)
    # Until the client knows another one.
    @routes[header.dcid] = state
    @accepted.call(state)
    attempt(state, &.read_packet(path, packet))
  end

  private def reply(path : Ngtcp2::Path, size : Int32) : Nil
    @sockets[path.local].send(@buffer[0, size], path.remote)
  end

  # Sends whatever *state* has.
  private def flush(state : State) : Nil
    return if state.over?
    connection = state.connection
    if close = state.close
      size = connection.write_close(@buffer, close)
      reply(connection.send_path, size) if size > 0
      state.over = true
      return
    end

    while datagram = state.datagrams.shift?
      result = attempt(state, &.write_datagram(@buffer, datagram))
      return unless result
      state.datagrams.unshift(datagram) unless result.datagram_accepted?
      break unless result.packet?
      reply(connection.send_path, result.size)
    end
    state.outgoing.to_a.each { |id, stream| return unless flush(state, id, stream) }
    while (result = attempt(state, &.write_packet(@buffer))) && result.packet?
      reply(connection.send_path, result.size)
    end
  end

  # Returns whether the connection still works.
  private def flush(state : State, id : Int64, stream : Outgoing) : Bool
    loop do
      result = attempt(state, &.write_stream(@buffer, id, stream.next_chunks, fin: stream.ends?))
      return false unless result
      result.stream_bytes.try { |taken| stream.advance(taken) }
      over = result.fin? || stream_gone?(result) || stream.idle?(result.stream_bytes)
      state.outgoing.delete(id) if over
      reply(state.connection.send_path, result.size) if result.packet?
      return true if over || !result.packet?
    end
  end

  private def stream_gone?(result : Ngtcp2::WriteResult) : Bool
    result.status.stream_not_found? || result.status.stream_shut_write?
  end

  # Runs the block, and ends the connection if it raises, like the documentation
  # of `Ngtcp2::CloseInfo` advises.
  private def attempt(state : State, & : Ngtcp2::Connection -> T) : T? forall T
    yield state.connection
  rescue error : Ngtcp2::Error
    state.error = error
    if info = Ngtcp2::CloseInfo.for(error)
      state.close = info
      flush(state)
    end
    state.over = true
    nil
  end

  # Generous transport parameters.
  def self.params : Ngtcp2::TransportParams
    params = Ngtcp2::TransportParams.new
    params.initial_max_data = 4_194_304
    params.initial_max_stream_data_bidi_local = 1_048_576
    params.initial_max_stream_data_bidi_remote = 1_048_576
    params.initial_max_stream_data_uni = 1_048_576
    params.initial_max_streams_bidi = 100
    params.initial_max_streams_uni = 100
    params.active_connection_id_limit = 8
    params.max_idle_timeout = 10.seconds
    params.max_datagram_frame_size = 65_535
    params
  end
end
