require "../../spec_helper"

describe Ngtcp2::SendQueue do
  it "drops chunks when all of their bytes are acknowledged" do
    queue = Ngtcp2::SendQueue.new
    queue.push({Bytes.new(10), Bytes.empty, Bytes.new(20), Bytes.new(5)}, 32)
    queue.bytesize.should eq 32
    {9 => 32, 10 => 22, 29 => 22, 30 => 2, 31 => 2, 32 => 0}.each do |offset, left|
      queue.ack(offset.to_u64)
      queue.bytesize.should eq left
    end
    queue.push({Bytes.new(3)}, 3)
    queue.ack(34)
    queue.bytesize.should eq 3
    queue.ack(35)
    queue.bytesize.should eq 0
  end
end
