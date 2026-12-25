require "openssl"

module Ngtcp2
  # :nodoc:
  #
  # Linker flags for the libraries chosen by `scripts/build-ngtcp2.sh`. Without
  # an `ext/build-config` the system libraries are used.
  #
  # Bundled libraries are given as files, because the compiler puts its own
  # library directory (all of Homebrew, for example) ahead of any `-L` here. They
  # precede the standard library's `-lssl -lcrypto`, so that Crystal's OpenSSL
  # bindings resolve to the same copy as libngtcp2_crypto_ossl. `Runtime`
  # verifies the outcome at startup. On macOS the linker is told to drop libraries
  # nothing resolves to, which is the system's OpenSSL when it is not used.
  module Link
    {% begin %}
      {% config = read_file?("#{__DIR__}/../../../ext/build-config") || "" %}
      {% dir = "#{__DIR__}/../../../ext/install/lib".id %}
      {% unused = flag?(:darwin) ? " -Wl,-dead_strip_dylibs".id : "".id %}
      {% extension = flag?(:darwin) ? "dylib".id : "so".id %}
      {% if config.includes?("NGTCP2=bundled") %}
        NGTCP2 = {{ "'#{dir}/libngtcp2.#{extension}' -L'#{dir}' -Wl,-rpath,'#{dir}'#{unused}" }}
        CRYPTO = {{ "'#{dir}/libngtcp2_crypto_ossl.#{extension}'" }}
      {% else %}
        NGTCP2 = "`pkg-config --libs libngtcp2 || printf %s '-lngtcp2'`"
        CRYPTO = "`pkg-config --libs libngtcp2_crypto_ossl || printf %s '-lngtcp2_crypto_ossl'`"
      {% end %}
      {% if config.includes?("OPENSSL=bundled") %}
        OPENSSL = {{ "'#{dir}/libssl.#{extension}' '#{dir}/libcrypto.#{extension}'" }}
      {% else %}
        OPENSSL = "`pkg-config --libs --silence-errors libssl libcrypto || printf %s '-lssl -lcrypto'`"
      {% end %}
    {% end %}
  end
end
