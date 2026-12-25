require "../spec_helper"

# A wrong binding is a crash that a peer can trigger, so nothing here is checked
# by hand: the C compiler compares everything with the installed headers.
describe "ABI" do
  it "checks against the headers of the library in use" do
    CHeaders.compile(%(_Static_assert(!__builtin_strcmp(NGTCP2_VERSION, "#{Ngtcp2.library_version}"), "version");)).should eq ""
  end

  {"lib_ngtcp2" => 60, "lib_ngtcp2_crypto" => 20, "lib_openssl_ext" => 30}.each do |file, minimum|
    it "declares the functions of #{file} like the headers" do
      # The two functions that take callbacks are checked below.
      functions = ABI.functions(ABI.source(file)).reject(&.parameters.any?(&.last.in?("ClientHello", "NewSession")))
      functions.size.should be > minimum
      CHeaders.compile(functions.join { |function| ABI.redeclaration(function) }).should eq ""
    end
  end

  it "names the parameters of ngtcp2's functions in the order of the headers" do
    {"lib_ngtcp2", "lib_ngtcp2_crypto"}.each do |file|
      ABI.functions(ABI.source(file)).each do |function|
        names = function.parameters.map(&.first)
        {function.name, names}.should eq({function.name, CHeaders.parameter_names(function.name)})
      end
    end
  end

  it "gives every struct the layout of the headers" do
    layouts = ABI.layouts
    ABI::STRUCTS.each_value { |name| layouts.should contain("sizeof(#{name})") }
    CHeaders.compile(layouts).should eq ""
  end

  it "gives every constant the value of the headers" do
    constants = ABI.constants
    constants.lines.size.should be > 40
    CHeaders.compile(constants).should eq ""
  end

  it "gives every enum the values of the headers" do
    CHeaders.compile(ABI.enums).should eq ""
  end

  it "gives every callback the type of the headers" do
    source = ABI.source("lib_ngtcp2")
    types = ABI.callbacks(source)
    code = String.build do |io|
      members = ABI.callback_members(source, "Callbacks")
      # Superseded by newer members, and always null.
      unused = members.select { |_, type| type == "Void*" }.keys
      unused.should eq %w(stream_close recv_stateless_reset get_new_connection_id dcid_status get_path_challenge_data stream_stop_sending)
      members.reject(unused).each { |member, type| io << ABI.assignment("ngtcp2_callbacks", member, types[type]) }
      ABI.callback_members(source, "Settings").each do |member, type|
        io << ABI.assignment("ngtcp2_settings", member, types[type]) if types.has_key?(type)
      end
      crypto = ABI.source("lib_ngtcp2_crypto")
      io << ABI.assignment("ngtcp2_crypto_conn_ref", "get_conn", ABI.callbacks(crypto)["GetConn"])
    end
    code.should contain "log_write"
    code.should contain "qlog_write"
    CHeaders.compile(code).should eq ""
  end

  it "gives OpenSSL's callbacks the type of the headers" do
    types = ABI.callbacks(ABI.source("lib_openssl_ext"))
    types.keys.sort!.should eq %w(ClientHello NewSession)
    code = types.join do |name, type|
      parameters = type[0].map { |parameter| ABI.c_type(parameter) }.join(", ")
      "typedef #{ABI.c_type(type[1])} (*Crystal#{name})(#{parameters});\n"
    end
    code += <<-C
      static void check(SSL_CTX *ctx, CrystalClientHello hello, CrystalNewSession session) {
        SSL_CTX_set_client_hello_cb(ctx, hello, NULL);
        SSL_CTX_sess_set_new_cb(ctx, session);
      }
      void use(void) { check(NULL, NULL, NULL); }
      C
    CHeaders.compile(code).should eq ""
  end

  # Types alone do not tell an offset from a length.
  it "names the parameters of every callback in the order of the headers" do
    members = CHeaders.members("ngtcp2_callbacks").merge(CHeaders.members("ngtcp2_settings"))
    trampolines = ABI.trampolines
    trampolines.size.should eq 30
    trampolines.each do |callback, names|
      {callback, names}.should eq({callback, CHeaders.parameter_names(members[callback])})
    end
  end

  it "would notice mistakes" do
    wrong = ABI.functions("    fun x = ngtcp2_conn_get_expiry2(conn : Conn*) : Int32")
    CHeaders.compile(ABI.redeclaration(wrong.first)).should contain "ngtcp2_conn_get_expiry2"

    # The signature of begin_path_validation without flags.
    without_flags = { %w(Conn* Path* Path* Void*), "Int32" }
    CHeaders.compile(ABI.assignment("ngtcp2_callbacks", "begin_path_validation", without_flags)).should_not eq ""

    CHeaders.compile(ABI.equal("NGTCP2_ERR_DRAINING", -324)).should contain "NGTCP2_ERR_DRAINING"
    CHeaders.compile(ABI.equal("sizeof(ngtcp2_settings)", 1)).should_not eq ""
  end
end
