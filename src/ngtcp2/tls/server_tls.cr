require "digest/sha256"
require "weak_ref"
require "./tls"

module Ngtcp2
  # The TLS configuration of server connections.
  #
  # ```
  # context = OpenSSL::SSL::Context::Server.new
  # context.certificate_chain = "server.crt"
  # context.private_key = "server.key"
  # tls = Ngtcp2::ServerTLS.new(context, alpn: {"h3"})
  # ```
  #
  # Clients that offer none of the protocols in *alpn*, or no protocols at all,
  # are turned away with the alert `no_application_protocol`.
  #
  # To verify client certificates set the verify mode and the authorities of the
  # context.
  #
  # *hosts* are the contexts for clients that ask for a certain name, which can be
  # a wildcard like `"*.example.com"`. They get its certificate, and have to meet
  # its verify mode with its authorities, not those of the main context. A session
  # can only be resumed with the name it was made for. *hosts* cannot be combined
  # with `OpenSSL::SSL::Context::Server#on_server_name` on the main context. If an
  # `on_server_name` hook is used instead, note that it runs twice per ClientHello
  # (once during SNI/policy selection and once inside OpenSSL's SNI callback); if
  # it returns a fresh context on each call or a context that sets `alpn_protocol=`,
  # prepare the returned context with `#prepare`. Because trust digests are cached
  # per context, call `#prepare` after in-place CRL or trust-store updates on a
  # hook context, and create a new `ServerTLS` after in-place updates on the main
  # or *hosts* contexts. Changing a custom verify callback policy requires rotating
  # TLS session ticket keys so old tickets cannot resume.
  #
  # ```
  # main = OpenSSL::SSL::Context::Server.new
  # members = OpenSSL::SSL::Context::Server.new
  # members.verify_mode = OpenSSL::SSL::VerifyMode::PEER | OpenSSL::SSL::VerifyMode::FAIL_IF_NO_PEER_CERT
  # tls = Ngtcp2::ServerTLS.new(main, alpn: {"h3"}, hosts: {"members.example.com" => members})
  # ```
  #
  # With *early_data* clients that resume a session can send data before the
  # handshake is complete (0-RTT). An attacker can replay such data. OpenSSL
  # makes sure that each ticket is used for it only once per process, but another
  # server with the same ticket keys cannot know; so act on early data only if
  # doing it twice is harmless. For this OpenSSL keeps up to 20480 sessions, or
  # about 20 MB, per context.
  #
  # Clients that send early data act on what they remember from the connection before.
  # *early_data_context* is what the server announced at the level of the application,
  # for example the settings of HTTP/3: sessions cannot be resumed after it changed. That
  # matters if ticket keys outlive the server. For limits of the transport this is so
  # anyway.
  class ServerTLS < TLS
    private CALLBACK_LOCK         = Sync::Mutex.new
    private MAX_HOOK_POLICY_CACHE = 256

    getter? early_data : Bool

    @early_data_context : Bytes
    @hosts = {} of String => OpenSSL::SSL::Context::Server
    @main_policy : Bytes
    @host_policies = {} of String => Bytes
    @hook_policies_mutex = Sync::Mutex.new
    @hook_policies = {} of Void* => {WeakRef(OpenSSL::SSL::Context::Server), Bytes}
    # Makes sessions of hosts useless to other servers with the same context,
    # because they can have another idea of what clients of the host must present.
    @hosts_id : Bytes = Random::Secure.random_bytes(16)

    # Raises `ArgumentError` if a name in *hosts* is not a DNS name.
    def initialize(context : OpenSSL::SSL::Context::Server, *, alpn : Enumerable(String), @early_data : Bool = false,
                   hosts : Hash(String, OpenSSL::SSL::Context::Server)? = nil, early_data_context : Bytes = Bytes.empty)
      super(context, alpn)
      @early_data_context = early_data_context.dup
      @main_policy = TLS.trust_digest(context, include_verify_mode: true)
      hosts.try &.each do |name, host|
        key = ServerTLS.normalize_host(name)
        @hosts[key] = host
        @host_policies[key] = TLS.trust_digest(host, include_verify_mode: true)
        install_callbacks(host)
      end
      if !@hosts.empty? && context.@sni_callback_box
        raise ArgumentError.new("Cannot combine hosts: with on_server_name on the main context")
      end
      install_callbacks(context)
    end

    # Prepares *context* so that it can be returned from an
    # `OpenSSL::SSL::Context::Server#on_server_name` hook even if
    # `alpn_protocol=` is set on it, and refreshes its cached trust policy
    # digest (for example, after loading a new CRL in place). Call this after
    # any `alpn_protocol=` assignment or trust-store update on *context*.
    def prepare(context : OpenSSL::SSL::Context::Server) : Nil
      install_callbacks(context)
      cache_hook_policy(context, TLS.trust_digest(context, include_verify_mode: true))
    end

    private def hook_policy(context : OpenSSL::SSL::Context::Server) : Bytes
      key = context.to_unsafe.as(Void*)
      @hook_policies_mutex.synchronize do
        if (cached = @hook_policies[key]?) && cached[0].value.same?(context)
          return cached[1]
        end
      end
      policy = TLS.trust_digest(context, include_verify_mode: true)
      @hook_policies_mutex.synchronize do
        if (cached = @hook_policies[key]?) && cached[0].value.same?(context)
          return cached[1]
        end
        @hook_policies.clear if @hook_policies.size >= MAX_HOOK_POLICY_CACHE && !@hook_policies.has_key?(key)
        @hook_policies[key] = {WeakRef.new(context), policy}
      end
      policy
    end

    private def cache_hook_policy(context : OpenSSL::SSL::Context::Server, policy : Bytes) : Nil
      key = context.to_unsafe.as(Void*)
      @hook_policies_mutex.synchronize do
        @hook_policies.clear if @hook_policies.size >= MAX_HOOK_POLICY_CACHE && !@hook_policies.has_key?(key)
        @hook_policies[key] = {WeakRef.new(context), policy}
      end
    end

    private def install_callbacks(context : OpenSSL::SSL::Context) : Nil
      CALLBACK_LOCK.synchronize do
        LibOpenSSLExt.ctx_set_client_hello_cb(context, ->TLSCallbacks.client_hello(LibSSL::SSL, LibC::Int*, Void*), nil)
        LibSSL.ssl_ctx_set_alpn_select_cb(context, ->TLSCallbacks.select_alpn(LibSSL::SSL, UInt8**, UInt8*, UInt8*, LibC::Int, Void*), context.@alpn_protocol)
      end
    end

    # :nodoc:
    def self.normalize_host(name : String) : String
      normalized = name.starts_with?("*.") ? normalize?(name[2..]).try { |rest| "*.#{rest}" } : normalize?(name)
      normalized || raise ArgumentError.new("Invalid host name: #{name.inspect}")
    end

    # :nodoc:
    #
    # Returns the raw name in *data*, the server_name extension (RFC 6066 section 3).
    # OpenSSL rejects malformed ones later.
    def self.requested_name(data : Bytes) : String?
      return if data.size < 5 || data[2] != 0
      size = IO::ByteFormat::BigEndian.decode(UInt16, data[3, 2])
      return if data.size < 5 + size
      String.new(data[5, size])
    end

    # :nodoc:
    def configure(ssl : LibSSL::SSL, params : TransportParams, version : UInt32) : Bytes
      LibOpenSSLExt.set_accept_state(ssl)
      require_tls13(ssl)
      # Somebody else may have set the protocols of the context since.
      install_callbacks(@context)
      unless LibNgtcp2Crypto.ossl_configure_server_session(ssl) == 0
        TLS.openssl_error("Preparing the SSL object for QUIC failed")
      end
      # QUIC limits early data by flow control instead (RFC 9001 section 4.6.1).
      LibOpenSSLExt.set_max_early_data(ssl, @early_data ? UInt32::MAX : 0_u32)
      if @early_data && LibOpenSSLExt.set_quic_tls_early_data_enabled(ssl, 1) != 1
        TLS.openssl_error("Enabling early data failed")
      end

      session_context = IO::Memory.new
      session_context.write_bytes(version, IO::ByteFormat::BigEndian)
      params.write_early_data_context(session_context)
      @alpn.each { |protocol| session_context << protocol << '\0' }
      session_context << '\0'
      session_context.write(@early_data_context)
      session_context.to_slice
    end

    # :nodoc:
    #
    # Switches to the context for *name*, which the client asked for.
    #
    # Sessions can only be resumed in the same session ID context. Its first part
    # is *session_context*, so that clients never act on transport parameters that
    # are out of date. OpenSSL does not verify the client again when resuming, so
    # the name is another part: a client could take a session of a host that does
    # not verify clients to one that does.
    def choose_host(ssl : LibSSL::SSL, name : String?, session_context : Bytes) : OpenSSL::SSL::Context::Server
      digest = Digest::SHA256.new
      digest << session_context << (name ? "\1#{name}\0" : "\0")
      matched = name ? host_context(name) : nil
      chosen =
        if matched
          key, host = matched
          install_callbacks(host)
          LibSSL.ssl_set_ssl_ctx(ssl, host)
          digest << @hosts_id << @host_policies[key]
          host
        elsif name && (hooked = hook_context(name))
          install_callbacks(hooked)
          LibSSL.ssl_set_ssl_ctx(ssl, hooked)
          digest << "hook" << hook_policy(hooked)
          hooked
        else
          # Restore the main context in case an earlier ClientHello (before a
          # HelloRetryRequest) switched to a host context.
          LibSSL.ssl_set_ssl_ctx(ssl, @context)
          digest << @main_policy
          @context.as(OpenSSL::SSL::Context::Server)
        end
      adopt_context(ssl)
      id = digest.final
      unless LibOpenSSLExt.set_session_id_context(ssl, id, id.size) == 1
        TLS.openssl_error("Setting the session ID context failed")
      end
      chosen
    end

    # What `on_server_name` of the main context chooses, so that its policy is part
    # of the session ID context and its callbacks are in place.
    private def hook_context(name : String) : OpenSSL::SSL::Context::Server?
      return if name.includes?('\0')
      return unless box = @context.as(OpenSSL::SSL::Context::Server).@sni_callback_box
      return if box.null?
      Box(Proc(String, OpenSSL::SSL::Context::Server?)).unbox(box).call(name)
    end

    private def host_context(name : String) : {String, OpenSSL::SSL::Context::Server}?
      key = name.scrub.downcase.rchop('.')
      if host = @hosts[key]?
        return {key, host}
      end
      key.index('.').try do |dot|
        wildcard = "*#{key[dot..]}"
        @hosts[wildcard]?.try { |matched| {wildcard, matched} }
      end
    end

    # :nodoc:
    #
    # Verifies clients as the present context of *ssl* wants, which is that of a
    # host, the main context (including after switching back across a
    # HelloRetryRequest), or one chosen by an
    # `OpenSSL::SSL::Context::Server#on_server_name` hook. OpenSSL takes over
    # the certificate and the authorities by itself.
    def adopt_context(ssl : LibSSL::SSL) : Nil
      context = LibOpenSSLExt.get_ssl_ctx(ssl)
      callback = LibOpenSSLExt.ctx_get_verify_callback(context).as(Void*)
      if callback.null?
        store = TLS.verify_cert_store(context)
        callback = LibOpenSSLExt.x509_store_get_verify_cb(store).as(Void*) unless store.null?
      end
      # A null pointer would keep that of the main context.
      callback = ->(ok : LibC::Int, _ctx : LibCrypto::X509_STORE_CTX) { ok }.pointer if callback.null?
      LibOpenSSLExt.set_verify(ssl, LibSSL.ssl_ctx_get_verify_mode(context), callback.as(LibOpenSSLExt::VerifyCallback))
      param = LibSSL.ssl_get0_param(ssl)
      flags = LibOpenSSLExt::X509_VP_FLAG_OVERWRITE | LibOpenSSLExt::X509_VP_FLAG_RESET_FLAGS
      unless LibOpenSSLExt.x509_verify_param_set_inh_flags(param, flags) == 1
        TLS.openssl_error("Preparing verification parameters failed")
      end
      begin
        unless LibOpenSSLExt.set1_param(ssl, LibOpenSSLExt.ctx_get0_param(context)) == 1
          TLS.openssl_error("Verifying the client like the host failed")
        end
      ensure
        LibOpenSSLExt.x509_verify_param_set_inh_flags(param, 0_u32)
      end
    end

    # :nodoc:
    #
    # Returns the position in *offered*, the list a client sent, of the protocol
    # to use, or nil.
    def select_alpn(offered : Bytes) : {Int32, UInt8}?
      @alpn.each do |protocol|
        position = 0
        while position < offered.size
          size = offered[position]
          position += 1
          break if position + size > offered.size
          return {position, size} if offered[position, size] == protocol.to_slice
          position += size
        end
      end
    end
  end
end
