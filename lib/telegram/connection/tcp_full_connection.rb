# frozen_string_literal: true

require 'socket'
require 'zlib'

module Telegram
  module Connection
    # TCP connection handler EXACTLY like Telethon FullPacketCodec
    class TcpFullConnection
      class ConnectionError < StandardError; end

      def initialize(ip, port)
        @ip = ip
        @port = port
        @socket = nil
        @send_counter = 0  # Important or Telegram won't reply
      end

      def send(data)
        connect unless @socket
        
        # EXACTLY like Telethon: struct.pack('<ii', length, self._send_counter) + data
        length = data.length + 12  # total length, sequence number, packet and checksum (CRC32)
        packet_header = [length, @send_counter].pack('i<i<')  # signed int32, signed int32
        packet_data = packet_header + data
        crc32 = Zlib::crc32(packet_data)
        full_message = packet_data + [crc32].pack('L<')  # unsigned int32 for CRC
        
        @send_counter += 1
        
        Rails.logger.info "📤 TCP FULL: sending packet"
        Rails.logger.info "  length: #{length} (4 bytes)"
        Rails.logger.info "  counter: #{@send_counter-1} (4 bytes)" 
        Rails.logger.info "  data: #{data.length} bytes"
        Rails.logger.info "  crc32: #{crc32} (4 bytes)"
        Rails.logger.info "  total: #{full_message.length} bytes"
        Rails.logger.debug "📤 TCP packet HEX: #{full_message.unpack('H*')[0]}"
        
        written = @socket.write(full_message)
        Rails.logger.info "📤 TCP FULL: wrote #{written} bytes to socket"
        Rails.logger.info "📡 OUR TCP SEND (#{full_message.length} bytes): #{full_message.unpack1('H*')}"
      end

      def recv(timeout: 30)
        connect unless @socket
        
        Rails.logger.info "📥 TCP FULL: waiting for response (#{timeout}s timeout)..."
        
        ready = IO.select([@socket], nil, nil, timeout)
        unless ready
          Rails.logger.error "❌ TCP FULL: timeout after #{timeout}s"
          raise ConnectionError.new("Timeout waiting for response")
        end
        
        Rails.logger.info "📥 TCP FULL: data available, socket status: open=#{!@socket.closed?}"
        
        # Check if we can peek at data
        begin
          @socket.recv_nonblock(1, Socket::MSG_PEEK)
          Rails.logger.info "📥 TCP FULL: confirmed data is readable, proceeding..."
        rescue IO::WaitReadable
          Rails.logger.warn "⚠️ TCP FULL: data not ready despite select, retrying..."
          sleep(0.1)
        rescue => e
          Rails.logger.error "❌ TCP FULL: peek failed: #{e.message}"
          raise ConnectionError.new("Peek failed: #{e.message}")
        end
        
        # Read packet length and sequence (8 bytes: 4+4)
        begin
          packet_len_seq = read_exactly(8)
          packet_len, seq = packet_len_seq.unpack('i<i<')  # signed int32
          
          Rails.logger.info "📥 TCP FULL header: packet_len=#{packet_len}, seq=#{seq}"
          Rails.logger.debug "📥 TCP FULL header HEX: #{packet_len_seq.unpack('H*')[0]}"
        rescue ConnectionError => e
          # Check if the error message contains our decoded Telegram error
          if e.message.include?('AUTH_KEY_UNREGISTERED')
            Rails.logger.error "❌ TCP FULL: Auth key not registered - need to redo DH handshake"
            raise ConnectionError.new("AUTH_KEY_UNREGISTERED: The authorization key needs to be re-registered")
          elsif e.message.include?('FLOOD_WAIT')
            Rails.logger.error "❌ TCP FULL: Rate limited by Telegram server"
            raise ConnectionError.new("FLOOD_WAIT: Too many requests, please wait before trying again")
          else
            raise e
          end
          
          # Handle negative packet length (Telegram error format)
          if packet_len < 0
            Rails.logger.error "❌ TCP FULL: got negative packet_len=#{packet_len} - this is an error response"
            # For negative packet length, the actual data is the error code
            # Read the error code (should be in the sequence field or following bytes)
            error_code = seq  # In Telegram error format, seq contains the error code
            Rails.logger.error "❌ TCP FULL: Telegram error code: #{error_code}"
            raise ConnectionError.new("Telegram server error: #{error_code}")
          elsif packet_len < 8
            Rails.logger.error "❌ TCP FULL: invalid packet_len=#{packet_len} (minimum 8)"
            raise ConnectionError.new("Invalid packet length: #{packet_len}")
          end
        rescue ConnectionError => e
          # If we got a partial read and it looks like an error, try to interpret it
          if e.message.include?('Timeout reading') && e.message.include?('partial data received')
            partial_hex = e.message.match(/partial data received \(4 bytes\): ([0-9a-f]+)/i)&.[](1)
            if partial_hex
              partial_bytes = [partial_hex].pack('H*')
              error_code = partial_bytes.unpack('i<')[0]
              Rails.logger.error "❌ TCP FULL: Interpreted partial data as error code: #{error_code}"
              raise ConnectionError.new("Telegram server error: #{error_code}")
            end
          end
          raise e  # Re-raise original error if we can't interpret it
        end
        
        # Read remaining data (packet_len - 8 already read)
        remaining_data = read_exactly(packet_len - 8)
        
        # Extract body and checksum
        body = remaining_data[0...-4]  # All except last 4 bytes
        received_checksum = remaining_data[-4..-1].unpack('L<')[0]
        
        # Verify checksum 
        expected_checksum = Zlib::crc32(packet_len_seq + body)
        unless received_checksum == expected_checksum
          raise ConnectionError.new("Invalid checksum: got #{received_checksum}, expected #{expected_checksum}")
        end
        
        Rails.logger.debug "📥 TCP FULL body: #{body.length} bytes, checksum OK"
        body
      end

      private

      def connect
        # Close existing socket if any
        disconnect if @socket
        
        Rails.logger.info "🔌 TCP FULL: connecting to #{@ip}:#{@port}..."
        
        retries = 3
        begin
        @socket = TCPSocket.new(@ip, @port)
        @socket.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)
          # Set socket timeouts
          @socket.setsockopt(Socket::SOL_SOCKET, Socket::SO_RCVTIMEO, [30, 0].pack("l_2"))
          @socket.setsockopt(Socket::SOL_SOCKET, Socket::SO_SNDTIMEO, [30, 0].pack("l_2"))
          
          Rails.logger.info "✅ TCP FULL: connected to #{@ip}:#{@port}"
        rescue => e
          retries -= 1
          if retries > 0
            Rails.logger.warn "⚠️ TCP FULL: connection failed, retrying... (#{retries} left): #{e.message}"
            sleep(1)
            retry
          else
            Rails.logger.error "❌ TCP FULL: connection failed after all retries: #{e.message}"
            raise ConnectionError.new("Failed to connect to #{@ip}:#{@port}: #{e.message}")
          end
        end
      end
      
      def disconnect
        if @socket && !@socket.closed?
          Rails.logger.info "🔌 TCP FULL: closing connection"
          @socket.close rescue nil
        end
        @socket = nil
      end

      def read_exactly(bytes)
        Rails.logger.info "📥 TCP FULL: reading #{bytes} bytes..."
        
        total_read = 0
        result = ""
        
        while total_read < bytes
          remaining = bytes - total_read
          Rails.logger.debug "📥 TCP FULL: need #{remaining} more bytes..."
          
          # Use readpartial with timeout
          begin
            ready = IO.select([@socket], nil, nil, 30)  # 30 second timeout per read
            unless ready
              Rails.logger.error "❌ TCP FULL: timeout waiting for #{remaining} bytes"
              raise ConnectionError.new("Timeout reading #{remaining} bytes")
            end
            
            chunk = @socket.readpartial(remaining)
            Rails.logger.debug "📥 TCP FULL: got #{chunk.length} bytes chunk: #{chunk.unpack('H*')[0]}"
            
            if chunk.nil? || chunk.empty?
              Rails.logger.error "❌ TCP FULL: socket closed or empty chunk"
              raise ConnectionError.new("Socket closed while reading")
            end
            
            result += chunk
            total_read += chunk.length
          rescue EOFError => e
            Rails.logger.error "❌ TCP FULL: EOF after #{total_read}/#{bytes} bytes"
            raise ConnectionError.new("EOF while reading: #{e.message}")
          rescue => e
            Rails.logger.error "❌ TCP FULL: read error after #{total_read}/#{bytes} bytes: #{e.message}"
            if total_read > 0
              Rails.logger.info "📊 TCP FULL: partial data received (#{total_read} bytes): #{result.unpack('H*')[0]}"
              
              # Check if partial data looks like a Telegram error response
              if total_read == 4 && bytes == 8
                # We got 4 bytes when expecting 8 - this might be an error packet
                error_code = result.unpack('i<')[0]
                Rails.logger.error "❌ TCP FULL: detected Telegram error response: #{error_code}"
                if error_code < 0
                  case error_code
                  when -404
                    raise ConnectionError.new("Telegram server error: AUTH_KEY_UNREGISTERED (#{error_code})")
                  when -420
                    raise ConnectionError.new("Telegram server error: FLOOD_WAIT - rate limited (#{error_code})")
                  else
                    raise ConnectionError.new("Telegram server error: #{error_code}")
                  end
                end
              end
            end
            raise ConnectionError.new("Read error: #{e.message}")
          end
        end
        
        Rails.logger.info "✅ TCP FULL: successfully read #{result.length} bytes: #{result.unpack('H*')[0]}"
        Rails.logger.info "📡 OUR TCP RECV (#{result.length} bytes): #{result.unpack1('H*')}"
        result
      end
      
      # Helper method for TL string encoding
      def build_tl_string(str)
        bytes = str.encode('UTF-8').force_encoding('ASCII-8BIT')
        length = bytes.length
        
        if length < 254
          # Short string: length (1 byte) + data + padding
          padding = (4 - ((length + 1) % 4)) % 4
          [length].pack('C') + bytes + ("\x00" * padding)
        else
          # Long string: 254 (1 byte) + length (3 bytes) + data + padding  
          padding = (4 - (length % 4)) % 4
          "\xfe" + [length].pack('L<')[0,3] + bytes + ("\x00" * padding)
        end
      end
    end
  end
end
