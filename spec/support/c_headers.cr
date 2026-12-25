# The C side of the ABI check: finds the headers of the libraries this shard is
# linked against, and lets the C compiler judge statements about them. Missing
# headers or a missing compiler are failures, not reasons to skip.
module CHeaders
  ROOT = Path[__DIR__].parent.parent

  PROLOGUE = <<-C
    #include <stddef.h>
    #include <stdint.h>
    #include <stdio.h>
    #include <stdlib.h>
    #include <string.h>
    #include <time.h>
    #include <sys/types.h>
    #include <sys/socket.h>
    #include <netinet/in.h>
    /* Crystal cannot express const. */
    #define const
    #include <ngtcp2/ngtcp2.h>
    #include <ngtcp2/ngtcp2_crypto.h>
    #include <ngtcp2/ngtcp2_crypto_ossl.h>
    #include <openssl/ssl.h>
    #include <openssl/err.h>
    #include <openssl/evp.h>
    #include <openssl/x509.h>
    #include <openssl/x509v3.h>

    C

  class_getter flags : Array(String) do
    config = File.read(ROOT / "ext" / "build-config") rescue ""
    bundled = "-I#{ROOT / "ext" / "install" / "include"}"
    flags = [] of String
    flags << bundled if config.includes?("=bundled")
    flags.concat(pkg_config("libngtcp2")) unless config.includes?("NGTCP2=bundled")
    flags.concat(pkg_config("libcrypto")) unless config.includes?("OPENSSL=bundled")
    flags
  end

  private def self.pkg_config(library : String) : Array(String)
    output = IO::Memory.new
    status = Process.run("pkg-config", {"--cflags", library}, output: output, error: :inherit)
    raise "pkg-config does not find #{library}" unless status.success?
    output.to_s.split
  end

  # Returns the compiler's complaints about *code*, empty if there are none.
  def self.compile(code : String) : String
    errors = IO::Memory.new
    arguments = ["-std=gnu11", "-fsyntax-only", "-Werror", "-Wno-deprecated-declarations"] + flags + ["-x", "c", "-"]
    status = Process.run(ENV.fetch("CC", "cc"), arguments, input: IO::Memory.new(PROLOGUE + code), error: errors)
    raise "The C compiler failed silently" if !status.success? && errors.empty?
    errors.to_s
  end

  # The declarations of ngtcp2's headers without comments, on one line each.
  class_getter ngtcp2 : String do
    text = PROLOGUE.lines.select(&.includes?("ngtcp2/")).join('\n')
    output = IO::Memory.new
    status = Process.run(ENV.fetch("CC", "cc"), ["-E", "-P"] + flags + ["-x", "c", "-"],
      input: IO::Memory.new(text), output: output, error: :inherit)
    raise "Preprocessing the headers failed" unless status.success?
    output.to_s.gsub(/\s+/, ' ').gsub(';', ";\n")
  end

  # The names of the parameters of a function, or of a pointer to a function type.
  def self.parameter_names(name : String) : Array(String)
    match = ngtcp2.match(/(?:\b|\(\*)#{name}\)?\s*\(([^;]*)\);/) || raise "#{name} is not declared"
    return [] of String if match[1].strip.in?("void", "")
    match[1].split(',').map { |parameter| parameter[/(\w+)\s*(?:\[\w*\])?\s*$/, 1] }
  end

  # The type names of the members of a struct.
  def self.members(struct_name : String) : Hash(String, String)
    body = ngtcp2[/struct #{struct_name} \{(.*?)\} #{struct_name};/m, 1]
    body.scan(/(\w+)\s*\**\s*(\w+)(?:\[\w+\])?;/).to_h { |match| {match[2], match[1]} }
  end
end
