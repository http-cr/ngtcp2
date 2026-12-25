# Writes a packet into a buffer that is too small, which AddressSanitizer has to
# notice. Proves that tools/sanitize.sh would notice other mistakes.
require "../src/ngtcp2"

dest = LibC.malloc(16).as(UInt8*)
id = Ngtcp2::ConnectionID.random(20).bytes
versions = Slice[1_u32, 2_u32]
Ngtcp2::LibNgtcp2.pkt_write_version_negotiation(dest, 1200, 0, id, id.size, id, id.size, versions, versions.size)
puts "not noticed"
