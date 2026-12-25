# The server side of the interoperability test:
#
#     interop_server HOST PORT CERTIFICATE KEY [--retry]
#
# Serves until it is terminated, and prints a line for every connection.
require "./support/endpoint"
require "./support/interop"

abort "usage: interop_server HOST PORT CERTIFICATE KEY [--retry]" unless 4 <= ARGV.size <= 5
host, port, certificate, key = ARGV
context = OpenSSL::SSL::Context::Server.new
context.certificate_chain = certificate
context.private_key = key

states = {} of Ngtcp2::Connection => Endpoint::State
echoes = Set({Ngtcp2::Connection, Int64}).new
early = Hash(Ngtcp2::Connection, Int32).new(0)

callbacks = Ngtcp2::Callbacks.new
callbacks.on_stream_data do |connection, id, data, fin, offset, early_data|
  early[connection] += data.size if early_data
  connection.extend_max_offset(data.size)
  if offset == 0 && !data.empty?
    case command = data[0]
    when Interop::ECHO  then echoes << {connection, id}
    when Interop::RESET then connection.shutdown_stream_write(id, Interop::RESET_CODE)
    when Interop::STOP  then connection.shutdown_stream_read(id, Interop::STOP_CODE)
    when Interop::CLOSE
      states[connection].close = Ngtcp2::CloseInfo.application(Interop::CLOSE_CODE, Interop::CLOSE_REASON)
    else
      raise "Unknown command: #{command}"
    end
    data += 1
  end
  next unless echoes.includes?({connection, id})
  connection.extend_max_stream_offset(id, data.size)
  states[connection].send(id, data.dup, fin: fin)
end
callbacks.on_stream_close do |connection, id|
  echoes.delete({connection, id})
  connection.extend_max_streams_bidi(1)
end
callbacks.on_datagram { |connection, data| states[connection].datagrams << data.dup }
callbacks.on_handshake_confirmed do |connection|
  puts "CONNECTED version=#{connection.version} alpn=#{connection.alpn} sni=#{connection.server_name} " \
       "resumed=#{connection.session_resumed?} early=#{early[connection]}"
end

tls = Ngtcp2::ServerTLS.new(context, alpn: Interop::ALPN, early_data: true)
endpoint = Endpoint.new(Socket::IPAddress.new(host, port.to_i), callbacks, tls, retry: ARGV.includes?("--retry")) do |state|
  states[state.connection] = state
end
puts "READY"

loop do
  endpoint.run(1.hour) { states.each_value.any?(&.over?) }
  states.each_value.select(&.over?).to_a.each do |state|
    connection = state.connection
    puts "CLOSED retries=#{endpoint.retries} negotiations=#{endpoint.negotiations} path=#{connection.path.remote.port} " \
         "local=#{connection.local_close} remote=#{connection.remote_close} error=#{state.error.class}"
    states.delete(connection)
    endpoint.states.delete(connection)
    connection.destroy
  end
end
