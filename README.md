# ngtcp2

[ngtcp2](https://github.com/ngtcp2/ngtcp2) for Crystal: the QUIC transport
protocol (RFC 9000, 9001, 9002, 9221, 9369) with TLS 1.3 from OpenSSL.

ngtcp2 is a protocol engine. It turns received UDP datagrams into events, and
streams into datagrams to send, but has no sockets, fibers or timers. Those are up
to you. This shard is meant for writing QUIC libraries and unusual applications;
it does not give you an `IO` per stream.

- Client and server connections, streams, flow control and datagrams
- Certificate verification with names on by default, or your own (pinning)
- Session resumption and early data (0-RTT)
- Retry, address validation tokens, version negotiation, stateless reset
- Migration, NAT rebinding, preferred address, key update, path MTU discovery
- Memory safe: a connection keeps alive everything C points to, methods raise
  after `#destroy`, and callbacks may raise or destroy the connection
- No allocations and no copies of stream data per packet
- Export of keying material
- Stream resets with partial delivery (RESET_STREAM_AT), see [below](#partial-delivery)

## Installation

```yaml
dependencies:
  ngtcp2:
    github: http-cr/ngtcp2
    version: ~> 1.0
```

Requires Crystal 1.22.1 or later, Linux or macOS. In earlier versions, bugs of the
standard library can hang programs with several threads.

`shards install` runs `scripts/build-ngtcp2.sh`, which needs `pkg-config` and a C
compiler. It picks one of these, in this order:

| OpenSSL of the system | ngtcp2 of the system | Result |
|---|---|---|
| 3.5 or later | 1.26 or later, for the same OpenSSL | uses both |
| 3.5 or later | missing or unsuitable | builds ngtcp2 (needs curl, CMake and patch) |
| older | any | builds OpenSSL and ngtcp2 (needs curl, CMake, patch, Perl and make; takes minutes) |

Sources are downloaded from the projects' releases on GitHub, and their SHA-256
checksums are verified. Libraries are built in the `ext` directory of the shard,
and programs refer to them there: when you move a program to another machine,
bring `ext/install/lib` along and set `LD_LIBRARY_PATH`, or install the libraries
in the system. Programs cannot be linked statically with `--static`.

A process must have only one OpenSSL, because Crystal's standard library and
ngtcp2 share its objects. If the script builds OpenSSL, the whole program uses
that one. This is checked at program start: rather than corrupt memory, a program
with an unsuitable combination raises `Ngtcp2::IncompatibleLibraryError`.

Set `NGTCP2_BUNDLED=1` or `OPENSSL_BUNDLED=1` to build libraries even if the
system has suitable ones. Run the script again after upgrading the system's.

## Usage

This program connects a client and a server through UDP sockets. It needs a
certificate for `server.example`, and that of the authority that issued it.

```crystal
require "ngtcp2"
require "socket"

# Moves the packets of one connection.
class Peer
  getter connection : Ngtcp2::Connection
  @buffer = Bytes.new(1452)

  def initialize(@socket : UDPSocket, @connection)
  end

  # Sends *data* and the end of the stream.
  def send(stream_id : Int64, data : Bytes) : Nil
    loop do
      result = connection.write_stream(@buffer, stream_id, data, fin: true)
      # The connection refers to what it took until it is acknowledged.
      data += result.stream_bytes || 0
      transmit(result.size) if result.packet?
      return if result.fin?
      # Blocked by flow or congestion control.
      receive unless result.packet?
    end
  end

  # Sends and receives until the block is true.
  def run(& : -> Bool) : Nil
    until yield
      flush
      receive
    end
    flush
  end

  def flush : Nil
    while (result = connection.write_packet(@buffer)).packet?
      transmit(result.size)
    end
  end

  # Waits for a packet or a timer.
  def receive : Nil
    if expiry = connection.expiry
      @socket.read_timeout = (expiry.to_i64 - Ngtcp2.timestamp.to_i64).clamp(1, nil).nanoseconds
    end
    size, remote = @socket.receive(@buffer)
    connection.read_packet(Ngtcp2::Path.new(@socket.local_address, remote), @buffer[0, size])
  rescue IO::TimeoutError
    connection.handle_expiry
  end

  def close : Nil
    size = connection.write_close(@buffer, Ngtcp2::CloseInfo.application(0, "bye"))
    transmit(size) if size > 0
    connection.destroy
  end

  private def transmit(size : Int32) : Nil
    @socket.send(@buffer[0, size], connection.send_path.remote)
  end
end

# How much the other side may send, before `extend_max_*` allows more.
params = Ngtcp2::TransportParams.new
params.initial_max_data = 1_048_576
params.initial_max_stream_data_bidi_local = 262_144
params.initial_max_stream_data_bidi_remote = 262_144
params.initial_max_streams_bidi = 100
params.max_idle_timeout = 30.seconds

server_socket = UDPSocket.new
server_socket.bind("127.0.0.1", 0)

spawn do
  context = OpenSSL::SSL::Context::Server.new
  context.certificate_chain = "server.crt"
  context.private_key = "server.key"

  request = IO::Memory.new
  stream = nil
  callbacks = Ngtcp2::Callbacks.new.on_stream_data do |connection, id, data, fin|
    request.write(data)
    connection.extend_max_stream_offset(id, data.size)
    connection.extend_max_offset(data.size)
    stream = id if fin
  end

  packet = Bytes.new(1452)
  size, remote = server_socket.receive(packet)
  path = Ngtcp2::Path.new(server_socket.local_address, remote)
  header = Ngtcp2::Packet.accept(packet[0, size]) || raise "Not a QUIC client"
  peer = Peer.new(server_socket, Ngtcp2::Connection.server(
    tls: Ngtcp2::ServerTLS.new(context, alpn: {"shout"}),
    header: header, path: path, callbacks: callbacks, transport_params: params))
  peer.connection.read_packet(path, packet[0, size])

  peer.run { !stream.nil? }
  peer.send(stream.as(Int64), request.to_s.upcase.to_slice)
  begin
    peer.run { false }
  rescue Ngtcp2::DrainingError
    puts "The client left: #{peer.connection.remote_close}"
  end
  peer.connection.destroy
  server_socket.close
end

context = OpenSSL::SSL::Context::Client.new
context.ca_certificates = "ca.crt"

done = false
callbacks = Ngtcp2::Callbacks.new.on_stream_data do |_, _, data, fin|
  puts String.new(data)
  done = fin
end

socket = UDPSocket.new
socket.bind("127.0.0.1", 0)
client = Peer.new(socket, Ngtcp2::Connection.client(
  tls: Ngtcp2::ClientTLS.new(context, alpn: {"shout"}),
  server_name: "server.example",
  path: Ngtcp2::Path.new(socket.local_address, server_socket.local_address),
  callbacks: callbacks, transport_params: params))

client.run { client.connection.handshake_completed? }
client.send(client.connection.open_bidi_stream, "hello".to_slice)
client.run { done }
client.close
until server_socket.closed?
  sleep 10.milliseconds
end
```

It prints:

```text
HELLO
The client left: Application error 0x0: bye
```

A real server has many connections per socket. It finds the one a packet is for by
the packet's destination connection ID, which `Ngtcp2::Packet.decode_version_cid`
returns, and answers packets without a connection: see `Ngtcp2::Packet`. Connection
IDs come and go; `on_new_connection_id` and `on_connection_id_removed` tell.
`tools/support/endpoint.cr` is a small example that does all of this.

### Errors

Methods raise a subclass of `Ngtcp2::Error` when something is wrong with the
connection. `Ngtcp2::CloseInfo.for` knows whether to tell the peer, and what.

```crystal
def receive(connection : Ngtcp2::Connection, path : Ngtcp2::Path, packet : Bytes, buffer : Bytes) : Int32
  connection.read_packet(path, packet)
  0
rescue error : Ngtcp2::Error
  # Raised again by every packet that comes for a closed connection. The peer
  # should get the close again, from time to time.
  close = Ngtcp2::CloseInfo.for(error)
  close ? connection.write_close(buffer, close) : 0
end
```

After an error the connection can only be closed and destroyed, except that wrong
arguments and wrong order (`ArgumentError`, `Ngtcp2::InvalidStateError`) do no harm.

### Trusting certificates

Clients verify that the certificate of the server is for the `server_name`, and
issued by an authority that the `OpenSSL::SSL::Context::Client` trusts. To trust
particular certificates instead, give `Ngtcp2::ClientTLS` a verifier:

```crystal
fingerprint = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08".hexbytes
tls = Ngtcp2::ClientTLS.new(alpn: {"h3"}, verifier: ->(certificate : Ngtcp2::Certificate) {
  certificate.fingerprint == fingerprint
})
```

Set the context's `verify_mode` to `NONE` to trust anyone. Both also allow
connections without a `server_name`.

A server has one certificate for all clients, unless `Ngtcp2::ServerTLS` gets
others for some names. Clients that ask for these names also have to meet the
verify mode of their context:

```crystal
context = OpenSSL::SSL::Context::Server.new
members = OpenSSL::SSL::Context::Server.new
members.verify_mode = OpenSSL::SSL::VerifyMode::PEER | OpenSSL::SSL::VerifyMode::FAIL_IF_NO_PEER_CERT
tls = Ngtcp2::ServerTLS.new(context, alpn: {"h3"}, hosts: {"members.example.com" => members})
```

Contexts can be shared with TLS over TCP: protocols, versions and verifiers for QUIC
are set per connection.

### Partial delivery

With [RESET_STREAM_AT](https://datatracker.ietf.org/doc/html/draft-ietf-quic-reliable-stream-reset-11),
a stream can be reset so that its beginning arrives nevertheless. WebTransport needs that. ngtcp2 1.27
[does not have it](https://github.com/ngtcp2/ngtcp2/issues/1097), so when `scripts/build-ngtcp2.sh` builds
ngtcp2, it adds it with a patch (`patches/ngtcp2-reset-stream-at.patch`). A copy of the system is used
as it is. `Ngtcp2.reset_stream_at?` tells whether it is there; set `NGTCP2_BUNDLED=1` while running
`shards install` or the script to get it on any system.

Nothing changes unless both sides ask for it:

```crystal
params = Ngtcp2::TransportParams.new
params.reset_stream_at = true if Ngtcp2.reset_stream_at?
```

If the peer has set it too, this makes the first 9 bytes of a stream arrive before the reset:

```crystal
def give_up(connection : Ngtcp2::Connection, stream_id : Int64) : Nil
  allowed = connection.remote_transport_params.try(&.reset_stream_at?)
  connection.shutdown_stream_write(stream_id, 42_u64, reliable_size: allowed ? 9 : 0)
end
```

## Rules

- **Stream data must not change** after `#write_stream` took it, until
  `on_stream_data_acked` or `on_stream_close` says that the peer has it. It is not
  copied.
- **One fiber at a time.** A connection is not thread safe: use it from one fiber,
  or guard it with a lock. Different connections can be used in parallel, also when
  they share `ClientTLS`, `ServerTLS`, `Callbacks`, `Settings`, `TransportParams`
  and `TokenSecret`, as long as nobody changes those.
- **Callbacks must not block**, and cannot read or write packets. They run inside
  of the method that caused the event.
- Destroy connections when they are over. The garbage collector does so too, but
  does not know how much memory they take: about 100 KB each.

## Limitations

- No Windows, no static linking.
- TLS is OpenSSL's only; ngtcp2's other backends are not bound.
- Not bound: external pre-shared keys, client certificates after the handshake (QUIC
  has none), and writing several packets at once for UDP segmentation offload.

## Development

```sh
shards install
scripts/build-ngtcp2.sh      # shards does this for dependencies only
crystal spec
crystal tool format --check src spec tools
ameba src spec tools
```

The specs run connections over an in-memory network with virtual time. They
compare every function, struct, constant and callback of the bindings with the C
headers of the libraries in use, for which they need a C compiler (`CC`). They
also run the examples in this file and in the documentation.

| Tool | |
|---|---|
| `tools/interop.sh` | tests against [aioquic](https://github.com/aiortc/aioquic) in both directions |
| `tools/soak.cr` | looks for leaks and damaged data with connections in several threads |
| `tools/sanitize.sh` | runs the specs with AddressSanitizer checking what ngtcp2 does with the memory it is given |
| `tools/benchmark.cr` | measures handshakes and throughput |

## Contributing

1. Fork it (<https://github.com/http-cr/ngtcp2/fork>)
2. Create your feature branch (`git checkout -b my-new-feature`)
3. Commit your changes with specs (`git commit -am 'Add some feature'`)
4. Push to the branch (`git push origin my-new-feature`)
5. Create a new pull request

## Contributors

- [Stephen Belanger](https://github.com/Qard) - creator and maintainer

## License

MIT, see [LICENSE](LICENSE). ngtcp2 is under the MIT license, and OpenSSL under the
Apache License 2.0.
