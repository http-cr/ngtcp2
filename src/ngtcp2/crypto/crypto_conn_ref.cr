module Ngtcp2
  # Wrapper for ngtcp2_crypto_conn_ref
  #
  # Manages the connection reference used by the crypto layer to access
  # the ngtcp2 connection handle from SSL callbacks.
  # :nodoc:
  class CryptoConnRef
    @ref : LibCryptoOssl::CryptoConnRef
    @conn_handle : Pointer(Void)

    def initialize
      @conn_handle = Pointer(Void).null

      # Create callback that retrieves connection handle from storage
      get_conn_cb = ->(ref : Pointer(LibCryptoOssl::CryptoConnRef)) : Pointer(Void) {
        storage_ptr = ref.value.user_data.as(Pointer(Pointer(Void)))
        storage_ptr.value
      }

      @ref = LibCryptoOssl::CryptoConnRef.new(
        get_conn: get_conn_cb,
        user_data: pointerof(@conn_handle).as(Void*)
      )
    end

    # Set the connection handle after connection is created
    def connection_handle=(handle : Pointer(Void))
      @conn_handle = handle
    end

    # Get the raw pointer for use with crypto functions
    def to_unsafe : Pointer(LibCryptoOssl::CryptoConnRef)
      pointerof(@ref)
    end
  end
end
