# Opens and closes connections in several threads for a while, over a network
# that loses, repeats and reorders packets, and fails if data is damaged or
# memory grows:
#
#     soak [ROUNDS [THREADS]] [--ignore-growth]
#
# Every other connection is not destroyed but left to the garbage collector.
require "wait_group"
require "../src/ngtcp2"
require "../spec/support/fixtures"
require "../spec/support/pair"
require "../spec/support/native_heap"

ignore_growth = !ARGV.delete("--ignore-growth").nil?
rounds = (ARGV[0]? || 400).to_i
threads = (ARGV[1]? || 4).to_i
abort "usage: soak [ROUNDS [THREADS]] [--ignore-growth]" unless rounds >= 40 && threads > 0

class Soak
  PAYLOAD = Random.new(1).random_bytes(60_000)

  # With early data OpenSSL remembers thousands of sessions, which looks like a
  # leak for a while.
  @server_tls = Fixtures.server_tls
  @client_tls = Fixtures.client_tls

  # Runs one pair of connections from handshake to end.
  def run(seed : Int32) : Nil
    random = Random.new(seed)
    received = IO::Memory.new
    tickets = [] of Ngtcp2::SessionTicket
    server = Ngtcp2::Callbacks.new.on_stream_data do |connection, id, data|
      received.write(data)
      connection.extend_max_stream_offset(id, data.size)
      connection.extend_max_offset(data.size)
    end
    client = Ngtcp2::Callbacks.new.on_session_ticket { |_, ticket| tickets << ticket }
    pair = Pair.connected(client, server, client_tls: @client_tls, server_tls: @server_tls)
    raise "No session ticket" if tickets.empty?
    pair.drop = ->(_from_client : Bool, _data : Bytes) { random.rand < 0.05 }
    id = pair.client.open_bidi_stream
    pair.send(pair.client, id, PAYLOAD, fin: true)
    until received.size >= PAYLOAD.size
      pair.fire_timers if pair.exchange == 0
    end
    raise "Damaged data" unless received.to_slice == PAYLOAD
    pair.destroy if seed.even?
  end

  # Runs *count* pairs in each of *threads* threads.
  def run(count : Int32, threads : Int32) : Nil
    errors = Channel(Exception).new(threads)
    group = WaitGroup.new(threads)
    threads.times do |thread|
      work = -> do
        count.times { |index| run(thread * count + index) }
    rescue error
      errors.send(error)
    ensure
      group.done
      end
      in_thread("soak-#{thread}", work)
    end
    group.wait
    select
    when error = errors.receive
      raise error
    else
    end
  end

  private def in_thread(name : String, work : ->) : Nil
    {% if flag?(:execution_context) || Fiber.has_constant?(:ExecutionContext) %}
      Fiber::ExecutionContext::Isolated.new(name) { work.call }
    {% else %}
      spawn(name: name) { work.call }
    {% end %}
  end

  # The memory in use on the C heap and on the garbage collected heap.
  def memory : {Int64, Int64}
    4.times { GC.collect }
    stats = GC.stats
    {NativeHeap.used, (stats.heap_size - stats.free_bytes).to_i64}
  end
end

soak = Soak.new
soak.run(20, threads)
native, collected = soak.memory
start = Time.instant
soak.run(rounds, threads)
elapsed = Time.instant - start
native_after, collected_after = soak.memory

pairs = rounds * threads
native_growth = (native_after - native) / pairs
collected_growth = (collected_after - collected) / pairs
puts "#{pairs} pairs of connections in #{threads} threads in #{elapsed.total_seconds.round(1)} s"
puts "growth per pair: #{native_growth.round} bytes of C heap, #{collected_growth.round} bytes of garbage collected heap"
# A leaked pair is more than 100 KB. The allowance is for the last few pairs,
# which stale stack slots can keep alive.
abort "FAILED: memory grows" if !ignore_growth && (native_growth > 500 || collected_growth > 500)
puts "PASSED"
