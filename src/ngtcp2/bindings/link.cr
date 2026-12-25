require "openssl"

module Ngtcp2
  # :nodoc:
  #
  # Linker flags for the libraries chosen by `scripts/build-ngtcp2.sh`. Without
  # an `ext/build-config` the system libraries are used.
  #
  # The bundled OpenSSL is announced with `-L` ahead of the standard library's
  # own `-lssl -lcrypto`, so that Crystal's OpenSSL bindings resolve to the same
  # copy as libngtcp2_crypto_ossl. `Runtime` verifies the outcome at startup.
  module Link
    {% begin %}
      {% config = read_file?("#{__DIR__}/../../../ext/build-config") || "" %}
      {% lib_dir = "#{__DIR__}/../../../ext/install/lib" %}
      {% search = "-L'#{lib_dir.id}' -Wl,-rpath,'#{lib_dir.id}'" %}
      {% if config.includes?("NGTCP2=bundled") %}
        NGTCP2 = {{ "#{search.id} -lngtcp2" }}
        CRYPTO = {{ "#{search.id} -lngtcp2_crypto_ossl" }}
      {% else %}
        NGTCP2 = "`pkg-config --libs libngtcp2 || printf %s '-lngtcp2'`"
        CRYPTO = "`pkg-config --libs libngtcp2_crypto_ossl || printf %s '-lngtcp2_crypto_ossl'`"
      {% end %}
      {% if config.includes?("OPENSSL=bundled") %}
        OPENSSL = {{ "#{search.id} -lssl -lcrypto" }}
      {% else %}
        OPENSSL = "`pkg-config --libs --silence-errors libssl libcrypto || printf %s '-lssl -lcrypto'`"
      {% end %}
    {% end %}
  end
end
