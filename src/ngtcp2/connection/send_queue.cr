module Ngtcp2
  # :nodoc:
  #
  # The data of a stream that ngtcp2 may have to send again. ngtcp2 does not
  # copy stream data, and the garbage collector does not see its pointers.
  class SendQueue
    @chunks = Deque(Bytes).new
    # The stream offset of the first chunk.
    @offset = 0_u64

    # Adds the first *size* bytes of *chunks*.
    def push(chunks : Indexable(Bytes), size : Int32) : Nil
      chunks.each do |chunk|
        break if size == 0
        taken = Math.min(size, chunk.size)
        @chunks.push(chunk[0, taken]) unless taken == 0
        size -= taken
      end
    end

    # Drops the chunks that end before *offset*.
    def ack(offset : UInt64) : Nil
      while (chunk = @chunks.first?) && @offset + chunk.size <= offset
        @offset += chunk.size
        @chunks.shift
      end
    end

    def bytesize : UInt64
      @chunks.sum(0_u64, &.size)
    end
  end
end
