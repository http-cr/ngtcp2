# What the Crystal and the aioquic side of the interoperability test agree on.
# See tools/interop_aioquic.py for the other half.
#
# The first byte of a bidirectional stream says what the server has to do:
module Interop
  ALPN = {"ngtcp2-interop"}

  # Send back the rest of the stream.
  ECHO = 'E'.ord.to_u8
  # Reset the stream with `RESET_CODE`.
  RESET = 'R'.ord.to_u8
  # Refuse to receive the stream with `STOP_CODE`.
  STOP = 'S'.ord.to_u8
  # Close the connection with `CLOSE_CODE` and `CLOSE_REASON`.
  CLOSE = 'C'.ord.to_u8

  RESET_CODE   =  7_u64
  STOP_CODE    =  9_u64
  CLOSE_CODE   = 42_u64
  CLOSE_REASON = "told to"

  # Bytes that differ between offsets and between seeds.
  def self.payload(size : Int32, seed : Int32) : Bytes
    Bytes.new(size) { |index| ((index &* 31) ^ (index >> 8) ^ (index >> 16) ^ seed).to_u8! }
  end
end
