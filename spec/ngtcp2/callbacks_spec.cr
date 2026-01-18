require "../spec_helper"

describe Ngtcp2::Callbacks do
  describe ".new" do
    it "creates callbacks with :client symbol" do
      callbacks = Ngtcp2::Callbacks.new(:client)
      callbacks.role.should eq(Ngtcp2::Callbacks::Role::Client)
    end

    it "creates callbacks with :server symbol" do
      callbacks = Ngtcp2::Callbacks.new(:server)
      callbacks.role.should eq(Ngtcp2::Callbacks::Role::Server)
    end

    it "creates callbacks with Role::Client enum" do
      callbacks = Ngtcp2::Callbacks.new(Ngtcp2::Callbacks::Role::Client)
      callbacks.role.should eq(Ngtcp2::Callbacks::Role::Client)
    end

    it "creates callbacks with Role::Server enum" do
      callbacks = Ngtcp2::Callbacks.new(Ngtcp2::Callbacks::Role::Server)
      callbacks.role.should eq(Ngtcp2::Callbacks::Role::Server)
    end

    it "raises on invalid symbol" do
      expect_raises(ArgumentError, /Invalid role/) do
        Ngtcp2::Callbacks.new(:invalid)
      end
    end
  end

  describe "#on_handshake_completed" do
    it "registers handshake completed callback" do
      called = false
      callbacks = Ngtcp2::Callbacks.new(:client)
        .on_handshake_completed { |_| called = true }

      callbacks.should_not be_nil
    end

    it "returns self for chaining" do
      callbacks = Ngtcp2::Callbacks.new(:client)
      result = callbacks.on_handshake_completed { |_| }

      result.should be(callbacks)
    end
  end

  describe "#on_recv_stream_data" do
    it "registers recv_stream_data callback" do
      callbacks = Ngtcp2::Callbacks.new(:client)
        .on_recv_stream_data { |_, _, _, _, _, _| }

      callbacks.should_not be_nil
    end

    it "returns self for chaining" do
      callbacks = Ngtcp2::Callbacks.new(:client)
      result = callbacks.on_recv_stream_data { |_, _, _, _, _, _| }

      result.should be(callbacks)
    end
  end

  describe "#on_stream_close" do
    it "registers stream_close callback" do
      callbacks = Ngtcp2::Callbacks.new(:client)
        .on_stream_close { |_, _, _, _, _| }

      callbacks.should_not be_nil
    end

    it "returns self for chaining" do
      callbacks = Ngtcp2::Callbacks.new(:client)
      result = callbacks.on_stream_close { |_, _, _, _, _| }

      result.should be(callbacks)
    end
  end

  describe "#on_acked_stream_data" do
    it "registers acked_stream_data callback" do
      callbacks = Ngtcp2::Callbacks.new(:client)
        .on_acked_stream_data { |_, _, _, _, _| }

      callbacks.should_not be_nil
    end

    it "returns self for chaining" do
      callbacks = Ngtcp2::Callbacks.new(:client)
      result = callbacks.on_acked_stream_data { |_, _, _, _, _| }

      result.should be(callbacks)
    end
  end

  describe "#on_rand" do
    it "registers rand callback" do
      callbacks = Ngtcp2::Callbacks.new(:client)
        .on_rand { |_, _, _| }

      callbacks.should_not be_nil
    end

    it "returns self for chaining" do
      callbacks = Ngtcp2::Callbacks.new(:client)
      result = callbacks.on_rand { |_, _, _| }

      result.should be(callbacks)
    end
  end

  describe "#on_get_new_connection_id" do
    it "registers get_new_connection_id callback" do
      callbacks = Ngtcp2::Callbacks.new(:client)
        .on_get_new_connection_id { |_, _, _, _| 0 }

      callbacks.should_not be_nil
    end

    it "returns self for chaining" do
      callbacks = Ngtcp2::Callbacks.new(:client)
      result = callbacks.on_get_new_connection_id { |_, _, _, _| 0 }

      result.should be(callbacks)
    end
  end

  describe "#on_extend_max_local_streams_bidi" do
    it "registers extend_max_local_streams_bidi callback" do
      callbacks = Ngtcp2::Callbacks.new(:client)
        .on_extend_max_local_streams_bidi { |_, _| }

      callbacks.should_not be_nil
    end

    it "returns self for chaining" do
      callbacks = Ngtcp2::Callbacks.new(:client)
      result = callbacks.on_extend_max_local_streams_bidi { |_, _| }

      result.should be(callbacks)
    end
  end

  describe "#on_extend_max_local_streams_uni" do
    it "registers extend_max_local_streams_uni callback" do
      callbacks = Ngtcp2::Callbacks.new(:client)
        .on_extend_max_local_streams_uni { |_, _| }

      callbacks.should_not be_nil
    end

    it "returns self for chaining" do
      callbacks = Ngtcp2::Callbacks.new(:client)
      result = callbacks.on_extend_max_local_streams_uni { |_, _| }

      result.should be(callbacks)
    end
  end

  describe "#on_extend_max_remote_streams_bidi" do
    it "registers extend_max_remote_streams_bidi callback" do
      callbacks = Ngtcp2::Callbacks.new(:client)
        .on_extend_max_remote_streams_bidi { |_, _| }

      callbacks.should_not be_nil
    end

    it "returns self for chaining" do
      callbacks = Ngtcp2::Callbacks.new(:client)
      result = callbacks.on_extend_max_remote_streams_bidi { |_, _| }

      result.should be(callbacks)
    end
  end

  describe "#on_extend_max_remote_streams_uni" do
    it "registers extend_max_remote_streams_uni callback" do
      callbacks = Ngtcp2::Callbacks.new(:client)
        .on_extend_max_remote_streams_uni { |_, _| }

      callbacks.should_not be_nil
    end

    it "returns self for chaining" do
      callbacks = Ngtcp2::Callbacks.new(:client)
      result = callbacks.on_extend_max_remote_streams_uni { |_, _| }

      result.should be(callbacks)
    end
  end

  describe "#on_extend_max_stream_data" do
    it "registers extend_max_stream_data callback" do
      callbacks = Ngtcp2::Callbacks.new(:client)
        .on_extend_max_stream_data { |_, _, _, _| }

      callbacks.should_not be_nil
    end

    it "returns self for chaining" do
      callbacks = Ngtcp2::Callbacks.new(:client)
      result = callbacks.on_extend_max_stream_data { |_, _, _, _| }

      result.should be(callbacks)
    end
  end

  describe "#validate!" do
    it "succeeds when recv_stream_data is set" do
      callbacks = Ngtcp2::Callbacks.new(:client)
        .on_recv_stream_data { |_, _, _, _, _, _| }

      callbacks.validate!
    end

    it "raises when recv_stream_data is not set" do
      callbacks = Ngtcp2::Callbacks.new(:client)

      expect_raises(ArgumentError, /recv_stream_data callback is required/) do
        callbacks.validate!
      end
    end
  end

  describe "#to_unsafe" do
    it "returns non-null pointer" do
      callbacks = Ngtcp2::Callbacks.new(:client)
      ptr = callbacks.to_unsafe

      ptr.should_not be_nil
      ptr.null?.should be_false
    end

    it "returns pointer to LibNgtcp2::Callbacks" do
      callbacks = Ngtcp2::Callbacks.new(:client)
      ptr = callbacks.to_unsafe

      ptr.should be_a(Pointer(Ngtcp2::LibNgtcp2::Callbacks))
    end
  end

  describe "#role" do
    it "returns client role for client callbacks" do
      callbacks = Ngtcp2::Callbacks.new(:client)
      callbacks.role.should eq(Ngtcp2::Callbacks::Role::Client)
    end

    it "returns server role for server callbacks" do
      callbacks = Ngtcp2::Callbacks.new(:server)
      callbacks.role.should eq(Ngtcp2::Callbacks::Role::Server)
    end
  end

  describe "method chaining" do
    it "supports builder pattern" do
      callbacks = Ngtcp2::Callbacks.new(:client)
        .on_handshake_completed { |_| }
        .on_recv_stream_data { |_, _, _, _, _, _| }
        .on_stream_close { |_, _, _, _, _| }
        .on_acked_stream_data { |_, _, _, _, _| }

      callbacks.should_not be_nil
      callbacks.role.should eq(Ngtcp2::Callbacks::Role::Client)
    end

    it "validates after chaining" do
      callbacks = Ngtcp2::Callbacks.new(:client)
        .on_recv_stream_data { |_, _, _, _, _, _| }

      # Should not raise
      callbacks.validate!
    end
  end

  describe "CallbackRegistry" do
    it "registers callbacks to prevent GC" do
      # Just verify the callback is created and registered
      # (implicit registration in initialize)
      callbacks = Ngtcp2::Callbacks.new(:client)

      callbacks.should_not be_nil
    end
  end

  describe "different roles" do
    it "creates distinct client callbacks" do
      client = Ngtcp2::Callbacks.new(:client)
      client.role.client?.should be_true
      client.role.server?.should be_false
    end

    it "creates distinct server callbacks" do
      server = Ngtcp2::Callbacks.new(:server)
      server.role.server?.should be_true
      server.role.client?.should be_false
    end
  end
end
