require "../../spec_helper"

# What ngtcp2 gets back from callbacks, which it does not tell anyone.
describe Ngtcp2::Trampolines do
  it "provides random numbers" do
    Pair.open do |pair|
      context = Ngtcp2::LibNgtcp2::RandCtx.new
      context.native_handle = pair.client.@native.ref.as(Void*)
      first, second = Bytes.new(32), Bytes.new(32)
      {first, second}.each { |buffer| Ngtcp2::Trampolines.rand(buffer.to_unsafe, LibC::SizeT.new(32), pointerof(context)) }
      first.should_not eq Bytes.new(32)
      second.should_not eq first
    end
  end

  it "tells ngtcp2 to stop when a callback raised or destroyed the connection" do
    failure = Ngtcp2::ErrorCode::CallbackFailure.value
    pair = Pair.connected
    client = pair.client.@native.ref.as(Void*)
    Ngtcp2::Connection.dispatch(client) { }.should eq 0
    Ngtcp2::Connection.dispatch(client) { raise "callback" }.should eq failure
    # The first exception is the one that counts, so nothing else is run.
    Ngtcp2::Connection.dispatch(client) { fail "called again" }.should eq failure
    expect_raises(Ngtcp2::CallbackError, "callback") { pair.client.write_packet(pair.buffer, pair.now) }
    pair.destroy
  end
end
