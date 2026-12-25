module Garbage
  # Collects garbage, and overwrites what was freed.
  def self.churn : Nil
    5.times do
      GC.collect
      {16, 32, 64, 128, 256, 1024, 1500, 4096, 65_536}.each do |size|
        100.times { Bytes.new(size, 'Z'.ord.to_u8) }
      end
    end
  end
end
