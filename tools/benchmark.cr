# Measures how fast this shard is without a network in between: both sides of a
# connection run on one fiber, so real programs do about half of the work.
#
#     crystal build --release tools/benchmark.cr && ./benchmark
require "../src/ngtcp2"
require "../spec/support/fixtures"
require "../spec/support/pair"

module Benchmark
  TOTAL = 200_000_000

  # Runs the block, and prints how long it took and what it allocated per unit.
  private def self.measure(name : String, count : Int, unit : String, &) : Time::Span
    allocated = GC.stats.total_bytes
    start = Time.instant
    yield
    elapsed = Time.instant - start
    allocated = GC.stats.total_bytes - allocated
    puts "#{name.ljust(26)} #{(elapsed.total_nanoseconds / count).round.to_i.format} ns, #{allocated // count} bytes allocated per #{unit}"
    elapsed
  end

  def self.handshake : Nil
    client_tls, server_tls = Fixtures.client_tls, Fixtures.server_tls
    measure("handshake", 500, "pair of connections") do
      500.times { Pair.connected(client_tls: client_tls, server_tls: server_tls).destroy }
    end
  end

  # Sends one stream, and acknowledges it, without the overhead of `Pair`.
  def self.bulk(payload_size : Int32) : Nil
    received = 0
    server = Ngtcp2::Callbacks.new.on_stream_data do |connection, id, data|
      received += data.size
      connection.extend_max_stream_offset(id, data.size)
      connection.extend_max_offset(data.size)
    end
    settings = Ngtcp2::Settings.new
    settings.max_tx_udp_payload_size = payload_size
    settings.udp_payload_size_shaping = false
    pair = Pair.connected(server_callbacks: server, client_settings: settings, server_settings: settings)
    buffer = Bytes.new(payload_size)
    chunk = Bytes.new(65_536)
    client_path = pair.client.path
    server_path = pair.server.path
    now = pair.now
    id = pair.client.open_bidi_stream
    packets = 0
    pending = chunk
    count = TOTAL // payload_size

    elapsed = measure("bulk, #{payload_size} byte packets", count, "packet") do
      while received < TOTAL
        now += 10_000
        burst = 0
        loop do
          result = pair.client.write_stream(buffer, id, pending, now)
          pending += result.stream_bytes || 0
          pending = chunk if pending.empty?
          break unless result.packet?
          packets += 1
          pair.server.read_packet(server_path, buffer[0, result.size], now)
          break if (burst += 1) == 16
        end
        while (result = pair.server.write_packet(buffer, now)).packet?
          pair.client.read_packet(client_path, buffer[0, result.size], now)
        end
        if burst == 0
          now = Math.max(now, [pair.client.expiry, pair.server.expiry].compact.min)
          pair.client.handle_expiry(now)
          pair.server.handle_expiry(now)
        end
      end
    end
    puts "#{" " * 26} #{(received / elapsed.total_seconds / 1_000_000).round} MB/s, #{packets} packets"
    pair.destroy
  end
end

puts "ngtcp2 #{Ngtcp2.library_version}, Crystal #{Crystal::VERSION}"
Benchmark.handshake
Benchmark.bulk(1200)
Benchmark.bulk(1452)
