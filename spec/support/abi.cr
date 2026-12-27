# The Crystal side of the ABI check: turns the bindings into C statements that
# compile only if they are right.
module ABI
  # The C names of the types used in the bindings.
  TYPES = {
    "Void"                       => "void",
    "Int32"                      => "int",
    "Int64"                      => "int64_t",
    "UInt8"                      => "uint8_t",
    "UInt16"                     => "uint16_t",
    "UInt32"                     => "uint32_t",
    "UInt64"                     => "uint64_t",
    "LibC::Char"                 => "char",
    "LibC::Int"                  => "int",
    "LibC::UInt"                 => "unsigned int",
    "LibC::Long"                 => "long",
    "LibC::ULong"                => "unsigned long",
    "LibC::SizeT"                => "size_t",
    "LibC::SSizeT"               => "ngtcp2_ssize",
    "LibC::SocklenT"             => "ngtcp2_socklen",
    "LibC::Sockaddr"             => "ngtcp2_sockaddr",
    "LibC::Tm"                   => "struct tm",
    "LibSSL::SSL"                => "SSL *",
    "LibSSL::SSLContext"         => "SSL_CTX *",
    "LibCrypto::X509"            => "X509 *",
    "LibCrypto::X509_STORE"      => "X509_STORE *",
    "LibCrypto::X509VerifyParam" => "X509_VERIFY_PARAM *",
    "CertificateStack"           => "STACK_OF(X509)",
    "ObjectStack"                => "STACK_OF(X509_OBJECT)",
    "X509Object"                 => "X509_OBJECT",
    "X509CRL"                    => "X509_CRL",
    "Stack"                      => "OPENSSL_STACK",
    "ExNew"                      => "CRYPTO_EX_new",
    "ExDup"                      => "CRYPTO_EX_dup",
    "ExFree"                     => "CRYPTO_EX_free",
    "HandshakeState"             => "OSSL_HANDSHAKE_STATE",
    "VerifyCallback"             => "SSL_verify_cb",
    "LibCrypto::X509_STORE_CTX"  => "X509_STORE_CTX *",
    "Conn"                       => "ngtcp2_conn",
    "Mem"                        => "ngtcp2_mem",
    "OsslCtx"                    => "ngtcp2_crypto_ossl_ctx",
    "Session"                    => "SSL_SESSION",
    "ASN1Time"                   => "ASN1_TIME",
    "PKey"                       => "EVP_PKEY",
    "EncryptionLevel"            => "ngtcp2_encryption_level",
    "PathValidationResult"       => "ngtcp2_path_validation_result",
    "ConnectionIDStatus"         => "ngtcp2_connection_id_status_type",
  }

  STRUCTS = {
    "Info"               => "ngtcp2_info",
    "RandCtx"            => "ngtcp2_rand_ctx",
    "CID"                => "ngtcp2_cid",
    "ResetToken"         => "ngtcp2_stateless_reset_token",
    "PathChallengeData"  => "ngtcp2_path_challenge_data",
    "VersionCID"         => "ngtcp2_version_cid",
    "Addr"               => "ngtcp2_addr",
    "SockaddrUnion"      => "ngtcp2_sockaddr_union",
    "Path"               => "ngtcp2_path",
    "PathStorage"        => "ngtcp2_path_storage",
    "PreferredAddr"      => "ngtcp2_preferred_addr",
    "VersionInfo"        => "ngtcp2_version_info",
    "Vec"                => "ngtcp2_vec",
    "Settings"           => "ngtcp2_settings",
    "Callbacks"          => "ngtcp2_callbacks",
    "TransportParams"    => "ngtcp2_transport_params",
    "PktHd"              => "ngtcp2_pkt_hd",
    "PktInfo"            => "ngtcp2_pkt_info",
    "PktStatelessReset2" => "ngtcp2_pkt_stateless_reset2",
    "ConnInfo"           => "ngtcp2_conn_info",
    "CidToken2"          => "ngtcp2_cid_token2",
    "CryptoAead"         => "ngtcp2_crypto_aead",
    "CryptoCipher"       => "ngtcp2_crypto_cipher",
    "CryptoAeadCtx"      => "ngtcp2_crypto_aead_ctx",
    "CryptoCipherCtx"    => "ngtcp2_crypto_cipher_ctx",
    "CcErr"              => "ngtcp2_ccerr",
    "ConnRef"            => "ngtcp2_crypto_conn_ref",
  }

  # Members added by the bindings to describe padding.
  PADDING = {"PktInfo.alignment"}

  # What only an ngtcp2 with RESET_STREAM_AT has.
  RESET_STREAM_AT = {"TransportParams.reset_stream_at", "ngtcp2_conn_shutdown_stream_write_at", "ngtcp2_conn_get_stream_rx_last_offset"}

  # Whether the library in use does not have this function or struct member.
  def self.missing?(name : String) : Bool
    PADDING.includes?(name) || (!Ngtcp2.reset_stream_at? && RESET_STREAM_AT.includes?(name))
  end

  OPENSSL_CONSTANTS = {
    "CTRL_SET_TLSEXT_HOSTNAME"              => "SSL_CTRL_SET_TLSEXT_HOSTNAME",
    "CTRL_SET_SESS_CACHE_MODE"              => "SSL_CTRL_SET_SESS_CACHE_MODE",
    "CTRL_SET_MIN_PROTO_VERSION"            => "SSL_CTRL_SET_MIN_PROTO_VERSION",
    "CTRL_GET_VERIFY_CERT_STORE"            => "SSL_CTRL_GET_VERIFY_CERT_STORE",
    "TLS1_3_VERSION"                        => "TLS1_3_VERSION",
    "SESS_CACHE_CLIENT"                     => "SSL_SESS_CACHE_CLIENT",
    "SESS_CACHE_NO_INTERNAL"                => "SSL_SESS_CACHE_NO_INTERNAL",
    "TLSEXT_ERR_OK"                         => "SSL_TLSEXT_ERR_OK",
    "TLSEXT_ERR_ALERT_FATAL"                => "SSL_TLSEXT_ERR_ALERT_FATAL",
    "TLSEXT_ERR_NOACK"                      => "SSL_TLSEXT_ERR_NOACK",
    "ST_CR_ENCRYPTED_EXTENSIONS"            => "TLS_ST_CR_ENCRYPTED_EXTENSIONS",
    "EX_INDEX_SSL"                          => "CRYPTO_EX_INDEX_SSL",
    "TLSEXT_TYPE_SERVER_NAME"               => "TLSEXT_TYPE_server_name",
    "TLSEXT_TYPE_QUIC_TRANSPORT_PARAMETERS" => "TLSEXT_TYPE_quic_transport_parameters",
    "AD_INTERNAL_ERROR"                     => "SSL_AD_INTERNAL_ERROR",
    "AD_MISSING_EXTENSION"                  => "SSL_AD_MISSING_EXTENSION",
    "SENT_SHUTDOWN"                         => "SSL_SENT_SHUTDOWN",
    "RECEIVED_SHUTDOWN"                     => "SSL_RECEIVED_SHUTDOWN",
    "CLIENT_HELLO_SUCCESS"                  => "SSL_CLIENT_HELLO_SUCCESS",
    "CLIENT_HELLO_ERROR"                    => "SSL_CLIENT_HELLO_ERROR",
    "TLSEXT_TYPE_ALPN"                      => "TLSEXT_TYPE_application_layer_protocol_negotiation",
    "AD_BAD_CERTIFICATE"                    => "SSL_AD_BAD_CERTIFICATE",
    "AD_ILLEGAL_PARAMETER"                  => "SSL_AD_ILLEGAL_PARAMETER",
    "AD_CERTIFICATE_REQUIRED"               => "SSL_AD_CERTIFICATE_REQUIRED",
    "AD_NO_APPLICATION_PROTOCOL"            => "SSL_AD_NO_APPLICATION_PROTOCOL",
    "EARLY_DATA_ACCEPTED"                   => "SSL_EARLY_DATA_ACCEPTED",
    "V_ERR_CERT_REJECTED"                   => "X509_V_ERR_CERT_REJECTED",
    "CHECK_FLAG_NO_PARTIAL_WILDCARDS"       => "X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS",
    "X509_VP_FLAG_OVERWRITE"                => "X509_VP_FLAG_OVERWRITE",
    "X509_VP_FLAG_RESET_FLAGS"              => "X509_VP_FLAG_RESET_FLAGS",
  }

  # Codes that ngtcp2 does not name.
  UNNAMED = {"InvalidToken", "CryptoBufferExceeded", "NoViablePath"}

  # The versions of ngtcp2 that introduced a member, if not all supported ones have
  # it.
  SINCE = {"ExcessiveLoad" => 0x011b00}

  ENUMS = {
    "EncryptionLevel"      => {"ngtcp2_encryption_level", "NGTCP2_ENCRYPTION_LEVEL_"},
    "CongestionControl"    => {"ngtcp2_cc_algo", "NGTCP2_CC_ALGO_"},
    "TokenType"            => {"ngtcp2_token_type", "NGTCP2_TOKEN_TYPE_"},
    "PathValidationResult" => {"ngtcp2_path_validation_result", "NGTCP2_PATH_VALIDATION_RESULT_"},
    "ConnectionIDStatus"   => {"ngtcp2_connection_id_status_type", "NGTCP2_CONNECTION_ID_STATUS_TYPE_"},
    "CloseType"            => {"ngtcp2_ccerr_type", "NGTCP2_CCERR_TYPE_"},
    "ECN"                  => {"uint8_t", "NGTCP2_ECN_"},
    "PacketType"           => {"uint8_t", "NGTCP2_PKT_"},
    "TransportErrorCode"   => {"uint64_t", "NGTCP2_"},
    "ErrorCode"            => {"int", "NGTCP2_ERR_"},
  }

  # Members whose C name is not just the Crystal name in another style.
  MEMBERS = {
    "OneRTT"                     => "1RTT",
    "ZeroRTT"                    => "0RTT",
    "NotECT"                     => "NOT_ECT",
    "ECT0"                       => "ECT_0",
    "ECT1"                       => "ECT_1",
    "DropConnection"             => "DROP_CONN",
    "NoBuffer"                   => "NOBUF",
    "Protocol"                   => "PROTO",
    "PacketNumberExhausted"      => "PKT_NUM_EXHAUSTED",
    "StreamShutWrite"            => "STREAM_SHUT_WR",
    "ReceivedVersionNegotiation" => "RECV_VERSION_NEGOTIATION",
    "DiscardPacket"              => "DISCARD_PKT",
    "ConnectionIDBlocked"        => "CONN_ID_BLOCKED",
    "NoMemory"                   => "NOMEM",
  }

  record Function, name : String, parameters : Array({String, String}), result : String

  # The source text of a binding file.
  def self.source(name : String) : String
    File.read("#{__DIR__}/../../src/ngtcp2/bindings/#{name}.cr")
  end

  def self.functions(source : String) : Array(Function)
    source.lines.select(&.matches?(/^\s*fun /)).map do |line|
      match = line.match(/^\s*fun \w+ = (\w+)(?:\((.*)\))?(?: : (.+))?$/) || raise "Cannot parse #{line}"
      parameters = (match[2]? || "").split(", ", remove_empty: true).map do |parameter|
        name, type = parameter.split(" : ")
        {name, type}
      end
      Function.new(match[1], parameters, match[3]? || "Void")
    end.reject { |function| missing?(function.name) }
  end

  # Callback types: name to parameter types and result type.
  def self.callbacks(source : String) : Hash(String, {Array(String), String})
    source.scan(/^    alias (\w+) = ([^\n]*) -> ([^\n]*)$/m).to_h do |match|
      {match[1], {match[2].split(", "), match[3]}}
    end
  end

  # Names of the struct members with a callback type.
  def self.callback_members(source : String, struct_name : String) : Hash(String, String)
    body = source[/^    struct #{struct_name}\n(.*?)^    end/m, 1]
    body.scan(/^      (\w+) : (\w+\*?)$/m).to_h { |match| {match[1], match[2]} }
  end

  def self.c_type(type : String) : String
    base = type.rstrip('*').lchop("LibNgtcp2::")
    name = TYPES[base]? || STRUCTS[base]? || raise "Unknown type #{type}"
    "#{name}#{"*" * (type.size - type.rstrip('*').size)}"
  end

  # A redeclaration, which has to agree with the one in the header.
  def self.redeclaration(function : Function) : String
    parameters = function.parameters.map { |parameter| c_type(parameter[1]) }.join(", ")
    "extern #{c_type(function.result)} #{function.name}(#{parameters.presence || "void"});\n"
  end

  # An assignment that only compiles if the callback has the member's type.
  def self.assignment(struct_name : String, member : String, callback : {Array(String), String}) : String
    types = callback[0].map { |type| c_type(type) }.join(", ")
    "static void check_#{struct_name}_#{member}(#{struct_name} *s, #{c_type(callback[1])} (*f)(#{types})) { s->#{member} = f; }\n"
  end

  def self.equal(left : String, right) : String
    # Both as signed: an unsigned constant would convert a negative one.
    %(_Static_assert((long long)(#{left}) == #{right.to_i64!}LL, "#{left.gsub('"', "'")}");\n)
  end

  # Size and alignment of every struct, and size and offset of every member.
  # A Proc in a struct is a plain function pointer to C.
  def self.layouts : String
    String.build do |code|
      {% for library in [Ngtcp2::LibNgtcp2, Ngtcp2::LibNgtcp2Crypto] %}
        {% for name in library.constants %}
          {% type = library.constant(name) %}
          {% if type.is_a?(TypeNode) && !type.instance_vars.empty? && type.class? == false %}
            c_name = STRUCTS[{{ name.stringify }}]
            code << equal("sizeof(#{c_name})", sizeof({{ type }}))
            code << equal("_Alignof(#{c_name})", alignof({{ type }}))
            {% for member in type.instance_vars %}
              unless missing?({{ "#{name}.#{member.name}" }})
                code << equal("sizeof(((#{c_name} *)0)->{{ member.name }})", {{ member.type <= Proc ? 8 : "sizeof(#{member.type})".id }})
                code << equal("offsetof(#{c_name}, {{ member.name }})", offsetof({{ type }}, @{{ member.name }}))
              end
            {% end %}
          {% end %}
        {% end %}
      {% end %}
    end
  end

  def self.constants : String
    String.build do |code|
      {% for library, prefix in {Ngtcp2::LibNgtcp2 => "NGTCP2_", Ngtcp2::LibNgtcp2Crypto => "NGTCP2_CRYPTO_", Ngtcp2::LibOpenSSLExt => nil} %}
        {% for name in library.constants %}
          {% unless library.constant(name).is_a?(TypeNode) %}
            {% if prefix %}
              c_name = {{ prefix + name.stringify }}
            {% else %}
              c_name = OPENSSL_CONSTANTS[{{ name.stringify }}]
            {% end %}
            code << equal(c_name, {{ library }}::{{ name }})
          {% end %}
        {% end %}
      {% end %}
    end
  end

  def self.enums : String
    String.build do |code|
      {% for name in %w(EncryptionLevel CongestionControl TokenType PathValidationResult ConnectionIDStatus CloseType ECN PacketType TransportErrorCode ErrorCode) %}
        type, prefix = ENUMS[{{ name }}]
        code << equal("sizeof(#{type})", sizeof(Ngtcp2::{{ name.id }}))
        Ngtcp2::{{ name.id }}.each do |member|
          next if UNNAMED.includes?(member.to_s)
          c_name = MEMBERS[member.to_s]? || member.to_s.gsub("ID", "Id").underscore.upcase
          code << "#if NGTCP2_VERSION_NUM >= #{SINCE[member.to_s]? || 0}\n" << equal(prefix + c_name, member.value) << "#endif\n"
        end
      {% end %}
    end
  end

  # Parameter names of the functions ngtcp2 calls, by callback.
  def self.trampolines : Hash(String, Array(String))
    names = {} of String => Array(String)
    {% for method in Ngtcp2::Trampolines.class.methods %}
      {% unless %w(for view).includes?(method.name.stringify) %}
        names[{{ method.name.stringify }}] = {{ method.args.map(&.name.stringify) }}
      {% end %}
    {% end %}
    names
  end
end
