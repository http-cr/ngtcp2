module Ngtcp2
  # :nodoc:
  #
  # The data of a stream that ngtcp2 may have to send again. ngtcp2 does not
  # copy stream data, and the garbage collector does not see its pointers.
  class SendQueue
    @chunks = Deque(Bytes).new
    # The stream offset of the first chunk.
    @offset = 0_u64
    getter bytesize = 0_u64

    # Adds the first *size* bytes of *chunks*.
    def push(chunks : Indexable(Bytes), size : Int32) : Nil
      chunks.each do |chunk|
        break if size == 0
        taken = Math.min(size, chunk.size)
        unless taken == 0
          @chunks.push(chunk[0, taken])
          @bytesize += taken.to_u64
        end
        size -= taken
      end
    end

    # Drops the chunks that end before *offset*.
    def ack(offset : UInt64) : Nil
      while (chunk = @chunks.first?) && @offset + chunk.size <= offset
        @offset += chunk.size
        @bytesize -= chunk.size.to_u64
        @chunks.shift
      end
    end
  end
end
