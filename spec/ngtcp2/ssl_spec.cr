require "../spec_helper"
require "openssl"

# Helper to create a test SSL context
private def create_test_ssl_ctx : LibSSL::SSLContext
  ctx = LibSSL.ssl_ctx_new(LibSSL.tls_method)
  raise "Failed to create SSL_CTX" if ctx.null?
  ctx
end

describe Ngtcp2::SSL do
  describe ".client" do
    it "creates a client SSL object" do
      ssl_ctx = create_test_ssl_ctx
      ssl = Ngtcp2::SSL.client(ssl_ctx)

      ssl.should_not be_nil
      ssl.client?.should be_true
      ssl.server?.should be_false
    end

    it "raises on null SSL_CTX" do
      null_ctx = Pointer(Void).null.as(LibSSL::SSLContext)

      expect_raises(Exception) do
        Ngtcp2::SSL.client(null_ctx)
      end
    end
  end

  describe ".server" do
    it "creates a server SSL object" do
      ssl_ctx = create_test_ssl_ctx
      ssl = Ngtcp2::SSL.server(ssl_ctx)

      ssl.should_not be_nil
      ssl.server?.should be_true
      ssl.client?.should be_false
    end

    it "raises on null SSL_CTX" do
      null_ctx = Pointer(Void).null.as(LibSSL::SSLContext)

      expect_raises(Exception) do
        Ngtcp2::SSL.server(null_ctx)
      end
    end
  end

  describe "#activate!" do
    it "activates client SSL state" do
      ssl_ctx = create_test_ssl_ctx
      ssl = Ngtcp2::SSL.client(ssl_ctx)

      # Should not raise
      ssl.activate!
    end

    it "activates server SSL state" do
      ssl_ctx = create_test_ssl_ctx
      ssl = Ngtcp2::SSL.server(ssl_ctx)

      # Should not raise
      ssl.activate!
    end

    it "returns self for chaining" do
      ssl_ctx = create_test_ssl_ctx
      ssl = Ngtcp2::SSL.client(ssl_ctx)

      result = ssl.activate!

      result.should be(ssl)
    end
  end

  describe "#hostname=" do
    it "sets SNI hostname for client" do
      ssl_ctx = create_test_ssl_ctx
      ssl = Ngtcp2::SSL.client(ssl_ctx)

      # Should not raise
      ssl.hostname = "example.com"
    end

    it "returns self for chaining" do
      ssl_ctx = create_test_ssl_ctx
      ssl = Ngtcp2::SSL.client(ssl_ctx)

      result = (ssl.hostname = "example.com")

      result.should be(ssl)
    end

    it "accepts various hostnames" do
      ssl_ctx = create_test_ssl_ctx
      ssl = Ngtcp2::SSL.client(ssl_ctx)

      ssl.hostname = "api.example.com"
      ssl.hostname = "localhost"
      ssl.hostname = "test.local"
    end
  end

  describe "#app_data=" do
    it "sets application data" do
      ssl_ctx = create_test_ssl_ctx
      ssl = Ngtcp2::SSL.client(ssl_ctx)

      test_ptr = Pointer(Void).new(0x1234_u64)

      # Should not raise
      ssl.app_data = test_ptr
    end

    it "returns self for chaining" do
      ssl_ctx = create_test_ssl_ctx
      ssl = Ngtcp2::SSL.client(ssl_ctx)

      test_ptr = Pointer(Void).new(0x1234_u64)
      result = (ssl.app_data = test_ptr)

      result.should be(ssl)
    end

    it "accepts null pointer" do
      ssl_ctx = create_test_ssl_ctx
      ssl = Ngtcp2::SSL.client(ssl_ctx)

      # Should not raise
      ssl.app_data = Pointer(Void).null
    end
  end

  describe "#app_data" do
    it "returns null by default" do
      ssl_ctx = create_test_ssl_ctx
      ssl = Ngtcp2::SSL.client(ssl_ctx)

      data = ssl.app_data

      data.null?.should be_true
    end

    it "returns previously set app data" do
      ssl_ctx = create_test_ssl_ctx
      ssl = Ngtcp2::SSL.client(ssl_ctx)

      test_ptr = Pointer(Void).new(0x1234_u64)
      ssl.app_data = test_ptr

      data = ssl.app_data

      data.should eq(test_ptr)
    end
  end

  describe "#client?" do
    it "returns true for client SSL" do
      ssl_ctx = create_test_ssl_ctx
      ssl = Ngtcp2::SSL.client(ssl_ctx)

      ssl.client?.should be_true
    end

    it "returns false for server SSL" do
      ssl_ctx = create_test_ssl_ctx
      ssl = Ngtcp2::SSL.server(ssl_ctx)

      ssl.client?.should be_false
    end
  end

  describe "#server?" do
    it "returns true for server SSL" do
      ssl_ctx = create_test_ssl_ctx
      ssl = Ngtcp2::SSL.server(ssl_ctx)

      ssl.server?.should be_true
    end

    it "returns false for client SSL" do
      ssl_ctx = create_test_ssl_ctx
      ssl = Ngtcp2::SSL.client(ssl_ctx)

      ssl.server?.should be_false
    end
  end

  describe "#destroyed?" do
    it "returns false before destruction" do
      ssl_ctx = create_test_ssl_ctx
      ssl = Ngtcp2::SSL.client(ssl_ctx)

      ssl.destroyed?.should be_false
    end

    it "returns true after destruction" do
      ssl_ctx = create_test_ssl_ctx
      ssl = Ngtcp2::SSL.client(ssl_ctx)

      ssl.destroy

      ssl.destroyed?.should be_true
    end
  end

  describe "#to_unsafe" do
    it "returns non-null pointer" do
      ssl_ctx = create_test_ssl_ctx
      ssl = Ngtcp2::SSL.client(ssl_ctx)

      ptr = ssl.to_unsafe

      ptr.should_not be_nil
      ptr.null?.should be_false
    end

    it "returns void pointer" do
      ssl_ctx = create_test_ssl_ctx
      ssl = Ngtcp2::SSL.client(ssl_ctx)

      ptr = ssl.to_unsafe

      ptr.should be_a(Pointer(Void))
    end
  end

  describe "#destroy" do
    it "destroys the SSL object" do
      ssl_ctx = create_test_ssl_ctx
      ssl = Ngtcp2::SSL.client(ssl_ctx)

      # Should not raise
      ssl.destroy

      ssl.destroyed?.should be_true
    end

    it "is idempotent" do
      ssl_ctx = create_test_ssl_ctx
      ssl = Ngtcp2::SSL.client(ssl_ctx)

      ssl.destroy
      # Should not raise on second call
      ssl.destroy

      ssl.destroyed?.should be_true
    end
  end

  describe "method chaining" do
    it "supports builder pattern for client" do
      ssl_ctx = create_test_ssl_ctx
      test_ptr = Pointer(Void).new(0x1234_u64)

      ssl = Ngtcp2::SSL.client(ssl_ctx)
      ssl.hostname = "example.com"
      ssl.app_data = test_ptr
      ssl.activate!

      ssl.client?.should be_true
    end

    it "supports builder pattern for server" do
      ssl_ctx = create_test_ssl_ctx
      test_ptr = Pointer(Void).new(0x5678_u64)

      ssl = Ngtcp2::SSL.server(ssl_ctx)
      ssl.app_data = test_ptr
      ssl.activate!

      ssl.server?.should be_true
    end
  end

  describe "finalization" do
    it "automatically destroys on finalization" do
      ssl_ctx = create_test_ssl_ctx
      ssl = Ngtcp2::SSL.client(ssl_ctx)

      # Finalize should call destroy
      ssl.finalize

      ssl.destroyed?.should be_true
    end

    it "is safe to finalize after manual destroy" do
      ssl_ctx = create_test_ssl_ctx
      ssl = Ngtcp2::SSL.client(ssl_ctx)

      ssl.destroy
      # Should not raise
      ssl.finalize

      ssl.destroyed?.should be_true
    end
  end

  describe "app_data roundtrip" do
    it "preserves pointer through set/get" do
      ssl_ctx = create_test_ssl_ctx
      ssl = Ngtcp2::SSL.client(ssl_ctx)

      original_ptr = Pointer(Void).new(0xDEADBEEF_u64)
      ssl.app_data = original_ptr

      retrieved_ptr = ssl.app_data

      retrieved_ptr.should eq(original_ptr)
      retrieved_ptr.address.should eq(0xDEADBEEF_u64)
    end
  end
end
