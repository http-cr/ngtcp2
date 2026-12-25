module Ngtcp2
  # :nodoc:
  #
  # Checks, once at program start, that the libraries the process ended up with
  # are the ones the bindings describe. Memory corruption is the alternative.
  module Runtime
    MINIMUM_NGTCP2  =       0x011a00 # 1.26.0
    MINIMUM_OPENSSL = 0x30500000_u64

    def self.check : Nil
      if LibNgtcp2.version(MINIMUM_NGTCP2).null?
        raise IncompatibleLibraryError.new("ngtcp2 1.26.0 or later is required, found #{Ngtcp2.library_version}")
      end
      openssl = LibOpenSSLExt.version_num.to_u64
      check_openssl_version(openssl)
      unless single_openssl?
        raise IncompatibleLibraryError.new("libngtcp2_crypto_ossl uses a different copy of OpenSSL than Crystal's standard library; run scripts/build-ngtcp2.sh")
      end
      unless LibNgtcp2Crypto.ossl_init == 0
        raise IncompatibleLibraryError.new("libngtcp2_crypto_ossl failed to initialize")
      end
    end

    def self.check_openssl_version(version : UInt64) : Nil
      return if version >= MINIMUM_OPENSSL
      found = "#{version >> 28}.#{(version >> 20) & 0xff}.#{(version >> 4) & 0xff}"
      raise IncompatibleLibraryError.new("OpenSSL 3.5.0 or later is required, found #{found}")
    end

    # Resolves a libssl symbol from the point of view of libngtcp2_crypto_ossl
    # and compares it with the one this program calls. A symbol that cannot be
    # looked up means static linking, where only one copy can exist.
    def self.single_openssl? : Bool
      init = ->LibNgtcp2Crypto.ossl_init
      return true if LibC.dladdr(init.pointer, out info) == 0
      library = LibC.dlopen(info.dli_fname, LibC::RTLD_LAZY)
      return true if library.null?
      begin
        theirs = LibC.dlsym(library, "TLS_method")
        return true if theirs.null?
        same_method?(Proc(Void*).new(theirs, Pointer(Void).null).call)
      ensure
        LibC.dlclose(library)
      end
    end

    # TLS_method returns the address of static data.
    def self.same_method?(method : Void*) : Bool
      method == LibSSL.tls_method.as(Void*)
    end
  end
end
