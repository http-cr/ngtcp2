module Ngtcp2
  # Wrapper for version information transport parameter
  #
  # This represents version negotiation information exchanged during the QUIC
  # handshake. Version negotiation allows clients and servers to agree on a
  # mutually supported QUIC version, enabling protocol evolution while
  # maintaining backward compatibility.
  #
  # ## Version Negotiation Process
  #
  # 1. Client sends Initial packet with its preferred QUIC version
  # 2. If server doesn't support that version, it sends Version Negotiation packet
  # 3. Client retries with a version from the server's supported list
  # 4. Once connected, both endpoints advertise their supported versions
  #
  # ## Common QUIC Versions
  #
  # - `0x00000001` - QUIC v1 (RFC 9000) - Current standard version
  # - `0x6b3343cf` - QUIC v2 (RFC 9369) - Updated version with improved features
  # - Reserved versions for greasing and compatibility testing
  #
  # ## Usage Example - Version Negotiation
  #
  # ```
  # # Server configuration supporting multiple QUIC versions
  # version_info = Ngtcp2::VersionInfo.new(
  #   chosen_version: Ngtcp2::LibNgtcp2::NGTCP2_PROTO_VER_V1,
  #   available_versions: [
  #     Ngtcp2::LibNgtcp2::NGTCP2_PROTO_VER_V1, # QUIC v1
  #     Ngtcp2::LibNgtcp2::NGTCP2_PROTO_VER_V2, # QUIC v2
  #   ]
  # )
  #
  # # Set version info in transport parameters
  # params = Ngtcp2::TransportParams.new
  # params.version_info = version_info
  #
  # # Create connection with version negotiation support
  # connection = Ngtcp2::Connection.server_new(
  #   dcid: dcid,
  #   scid: scid,
  #   path: path,
  #   version: Ngtcp2::LibNgtcp2::NGTCP2_PROTO_VER_V1,
  #   callbacks: callbacks,
  #   settings: settings,
  #   transport_params: params
  # )
  # ```
  #
  # ## Client Version Selection
  #
  # ```
  # # Client tries newest version first, falls back to older versions
  # preferred_versions = [
  #   Ngtcp2::LibNgtcp2::NGTCP2_PROTO_VER_V2,
  #   Ngtcp2::LibNgtcp2::NGTCP2_PROTO_VER_V1,
  # ]
  #
  # version_info = Ngtcp2::VersionInfo.new(
  #   chosen_version: preferred_versions.first,
  #   available_versions: preferred_versions
  # )
  # ```
  class VersionInfo
    # The QUIC version chosen for this connection.
    # This is negotiated during the handshake.
    #
    # ```
    # info = Ngtcp2::VersionInfo.new(0x00000001_u32, [0x00000001_u32])
    # info.chosen_version # => 0x00000001_u32
    # ```
    getter chosen_version : UInt32

    # The list of QUIC versions supported by this endpoint.
    # The peer can use this to upgrade to a better version in future connections.
    #
    # ```
    # info = Ngtcp2::VersionInfo.new(0x00000001_u32, [0x00000001_u32, 0x6b3343cf_u32])
    # info.available_versions # => [0x00000001_u32, 0x6b3343cf_u32]
    # ```
    getter available_versions : Array(UInt32)

    # Creates a new `VersionInfo` with the specified chosen and available versions.
    #
    # - `chosen_version` - The version being used for this connection
    # - `available_versions` - All versions this endpoint supports
    #
    # The `chosen_version` should typically be included in `available_versions`,
    # though this is not strictly required by the protocol.
    #
    # ```
    # info = Ngtcp2::VersionInfo.new(
    #   chosen_version: 0x00000001_u32,
    #   available_versions: [0x00000001_u32, 0x6b3343cf_u32]
    # )
    # ```
    def initialize(@chosen_version : UInt32, @available_versions : Array(UInt32))
    end

    # :nodoc:
    # Converts to the low-level `LibNgtcp2::VersionInfo` structure.
    #
    # This serializes the version list into the wire format (big-endian 32-bit
    # integers) required by the QUIC transport parameters.
    #
    # ```
    # info = Ngtcp2::VersionInfo.new(0x00000001_u32, [0x00000001_u32])
    # lib_info = info.to_lib
    # ```
    def to_lib : LibNgtcp2::VersionInfo
      ver_info = LibNgtcp2::VersionInfo.new
      ver_info.chosen_version = @chosen_version

      # Pack versions into bytes (each version is 4 bytes, big-endian)
      version_bytes = Bytes.new(@available_versions.size * 4)
      @available_versions.each_with_index do |version, idx|
        offset = idx * 4
        version_bytes[offset] = ((version >> 24) & 0xFF).to_u8
        version_bytes[offset + 1] = ((version >> 16) & 0xFF).to_u8
        version_bytes[offset + 2] = ((version >> 8) & 0xFF).to_u8
        version_bytes[offset + 3] = (version & 0xFF).to_u8
      end

      ver_info.available_versions = version_bytes.to_unsafe
      ver_info.available_versionslen = LibC::SizeT.new(version_bytes.size)

      ver_info
    end
  end
end
