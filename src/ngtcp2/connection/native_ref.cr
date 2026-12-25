module Ngtcp2
  # :nodoc:
  #
  # What the user data of an `ngtcp2_conn` and the application data of an `SSL`
  # point to. Lives outside of the garbage collected heap, so *owner* does not
  # keep the `Connection` alive; the connection keeps this alive instead.
  #
  # Starts with an `ngtcp2_crypto_conn_ref`, which libngtcp2_crypto requires.
  @[Extern]
  struct NativeRef
    property conn_ref = LibNgtcp2Crypto::ConnRef.new
    # Null once the connection is gone.
    property owner = Pointer(Void).null
  end
end
