require "../../spec_helper"
require "wait_group"

# Runs the block in *count* threads at once, and returns their results.
private def in_parallel(count : Int32, &block : Int32 -> T) : Array(T) forall T
  results = Array(T | Exception | Nil).new(count, nil)
  work = ->(index : Int32) do
    results.to_unsafe[index] = begin
      block.call(index)
    rescue error
      error
    end
  end
  {% if flag?(:execution_context) || Fiber.has_constant?(:ExecutionContext) %}
    done = WaitGroup.new(count)
    contexts = Array.new(count) { |index| Fiber::ExecutionContext::Isolated.new("spec-#{index}") { work.call(index); done.done } }
    done.wait
    contexts.each(&.wait)
  {% elsif flag?(:preview_mt) %}
    done = WaitGroup.new(count)
    count.times { |index| spawn { work.call(index); done.done } }
    done.wait
  {% else %}
    Array.new(count) { |index| Thread.new { work.call(index) } }.each(&.join)
  {% end %}
  results.map { |result| result.is_a?(Exception) ? raise(result) : result.as(T) }
end

describe "independent connections in parallel" do
  it "share contexts, callbacks and settings" do
    server_tls = Fixtures.server_tls(early_data: true)
    client_tls = Fixtures.client_tls
    params, settings = Fixtures.params, Ngtcp2::Settings.new
    secret = Ngtcp2::TokenSecret.random
    # Each connection belongs to one thread, and so do its entries.
    received = Hash(Ngtcp2::Connection, IO::Memory).new
    lock = Mutex.new
    callbacks = Ngtcp2::Callbacks.new.on_stream_data do |connection, id, data|
      lock.synchronize { received[connection] ||= IO::Memory.new }.write(data)
      connection.extend_max_stream_offset(id, data.size)
      connection.extend_max_offset(data.size)
    end

    threads = 4
    transferred = in_parallel(threads) do |index|
      payload = Random.new(index).random_bytes(100_000)
      5.times.sum do
        pair = Pair.connected(callbacks, callbacks, client_tls: client_tls, server_tls: server_tls,
          client_params: params, server_params: params, client_settings: settings, server_settings: settings, reset_secret: secret)
        begin
          pair.send(pair.client, pair.client.open_bidi_stream, payload, fin: true)
          pair.settle
          GC.collect
          data = lock.synchronize { received.delete(pair.server) }.should_not(be_nil)
          data.to_slice.should eq payload
          data.size
        ensure
          pair.destroy
        end
      end
    end
    transferred.should eq [500_000] * threads
  end

  it "can move between threads" do
    pair = Pair.connected
    in_parallel(1) do
      pair.send(pair.client, pair.client.open_bidi_stream, Bytes.new(10_000), fin: true)
      pair.settle
    end
    pair.server.stats.bytes_received.should be > 10_000
    in_parallel(1) { pair.destroy }
    pair.client.destroyed?.should be_true
  end
end
