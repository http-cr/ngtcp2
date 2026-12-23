require "log"

module Ngtcp2
  # :nodoc:
  module Memory
    Log = ::Log.for(self)

    def self.box(object : T) : Void* forall T
      Box.box(object)
    end

    def self.unbox(type : T.class, pointer : Void*) : T? forall T
      return nil if pointer.null?

      Box(T).unbox(pointer)
    end

    def self.unbox!(type : T.class, pointer : Void*) : T forall T
      raise ArgumentError.new("NULL pointer cannot be unboxed for #{T}") if pointer.null?

      Box(T).unbox(pointer)
    end

    def self.callback_guard(return_value : R, &block : Proc(Pointer(Void), LibC::SizeT, R)) : Proc(Pointer(Void), LibC::SizeT, R) forall R
      ->(ptr : Pointer(Void), len : LibC::SizeT) do
        begin
          block.call(ptr, len)
        rescue ex
          Log.error(exception: ex) { "callback failure" }
          return_value
        end
      end
    end

    def self.callback_guard_void(&block : Proc(Pointer(Void), LibC::SizeT, Nil)) : Proc(Pointer(Void), LibC::SizeT, Nil)
      callback_guard(nil, &block)
    end
  end
end
