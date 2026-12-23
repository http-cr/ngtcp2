module Ngtcp2
  # Crystal wrapper for ngtcp2_vec for I/O operations
  #
  # ngtcp2_vec is used for scatter/gather I/O operations, particularly
  # when sending stream data where multiple buffers need to be sent together.
  class Vec
    @vec : LibNgtcp2::Vec
    @data : Bytes

    # Create a Vec from a Bytes slice
    #
    # ```
    # data = Bytes[0x01, 0x02, 0x03, 0x04]
    # vec = Ngtcp2::Vec.new(data)
    # ```
    def initialize(@data : Bytes)
      @vec = LibNgtcp2::Vec.new
      @vec.base = @data.to_unsafe
      @vec.len = LibC::SizeT.new(@data.size)
    end

    # Returns the size of the buffer in bytes
    def size : Int32
      @vec.len.to_i
    end

    # Returns the base pointer
    def base : UInt8*
      @vec.base
    end

    # Returns pointer for FFI integration
    #
    # This allows Vec to be passed directly to ngtcp2 functions.
    def to_unsafe : Pointer(LibNgtcp2::Vec)
      pointerof(@vec)
    end

    # Create an array of ngtcp2_vec from multiple Bytes slices
    #
    # This is useful for sending multiple buffers in a single operation.
    #
    # ```
    # buffers = [Bytes[0x01, 0x02], Bytes[0x03, 0x04]]
    # vecs = Ngtcp2::Vec.from_slices(buffers)
    # ```
    def self.from_slices(slices : Array(Bytes)) : Array(LibNgtcp2::Vec)
      slices.map do |slice|
        vec = LibNgtcp2::Vec.new
        vec.base = slice.to_unsafe
        vec.len = LibC::SizeT.new(slice.size)
        vec
      end
    end
  end
end
