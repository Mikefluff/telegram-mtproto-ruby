# frozen_string_literal: true

require_relative '../connection/tcp_full_connection'

module Telegram
  module Senders
    # Plain sender EXACTLY like Telethon MTProtoPlainSender
    class MTProtoPlainSender
      class ConnectionError < StandardError; end
      class SecurityError < StandardError; end

      def initialize(ip, port)
        @ip = ip
        @port = port
        @connection = nil
        @last_msg_id = 0
      end

      def send(request_body)
        Rails.logger.debug "📡 MTProtoPlainSender.send() starting, request_body=#{request_body.length} bytes"
        
        @connection ||= Telegram::Connection::TcpFullConnection.new(@ip, @port)
        
        # EXACTLY like Telethon: struct.pack('<qqi', 0, msg_id, len(body)) + body
        msg_id = get_new_msg_id
        unencrypted_message = [0].pack('q<') + [msg_id].pack('q<') + [request_body.length].pack('i<') + request_body
        
        Rails.logger.info "📤 Sending unencrypted MTProto: auth_key_id=0, msg_id=#{msg_id}, len=#{request_body.length}"
        Rails.logger.info "🔍 MTProto message structure:"
        Rails.logger.info "  auth_key_id: 0 (8 bytes)"
        Rails.logger.info "  msg_id: #{msg_id} (8 bytes)"  
        Rails.logger.info "  length: #{request_body.length} (4 bytes)"
        Rails.logger.info "  body: #{request_body.length} bytes"
        Rails.logger.info "  total: #{unencrypted_message.length} bytes"
        Rails.logger.debug "🔍 MTProto message HEX: #{unencrypted_message.unpack('H*')[0]}"
        Rails.logger.debug "🔍 Request body HEX: #{request_body.unpack('H*')[0]}"
        
        @connection.send(unencrypted_message)
        
        # Read response
        Rails.logger.info "📥 Waiting for MTProto response..."
        
        begin
        body = @connection.recv(timeout: 30)
          Rails.logger.info "📥 Got MTProto response: #{body.length} bytes"
        rescue => e
          Rails.logger.error "❌ MTProto response failed: #{e.class}: #{e.message}"
          raise
        end
        
        if body.length < 20  # auth_key_id(8) + msg_id(8) + length(4) = 20 minimum
          raise ConnectionError.new("MTProto response too short: #{body.length}")
        end
        
        # Parse response EXACTLY like Telethon BinaryReader
        offset = 0
        auth_key_id = body[offset, 8].unpack('q<')[0]
        offset += 8
        
        unless auth_key_id == 0
          raise SecurityError.new("Bad auth_key_id: #{auth_key_id}")
        end
        
        remote_msg_id = body[offset, 8].unpack('q<')[0]
        offset += 8
        
        unless remote_msg_id != 0
          raise SecurityError.new("Bad msg_id: #{remote_msg_id}")
        end
        
        # Update last_msg_id like Telethon to ensure monotonicity
        if remote_msg_id > @last_msg_id
          @last_msg_id = remote_msg_id
          Rails.logger.debug "🕒 Updated last_msg_id from server: #{@last_msg_id}"
        end
        
        length = body[offset, 4].unpack('i<')[0]
        offset += 4
        
        unless length > 0
          raise SecurityError.new("Bad length: #{length}")
        end
        
        # Extract TL object data
        if offset + length > body.length
          raise ConnectionError.new("Response body truncated: need #{length}, have #{body.length - offset}")
        end
        
        response_body = body[offset, length]
        Rails.logger.info "✅ MTProto response parsed: #{response_body.length} bytes TL object"
        response_body
      end

      private

      def get_new_msg_id
        # Generate msg_id EXACTLY like Telethon (lines 244-252)
        now = Time.now.to_f  # time.time() equivalent 
        time_offset = 0      # time_offset for plain sender is 0
        now_adjusted = now + time_offset
        
        seconds = now_adjusted.to_i
        nanoseconds = ((now_adjusted - seconds) * 1e9).to_i
        new_msg_id = (seconds << 32) | (nanoseconds << 2)
        
        if @last_msg_id >= new_msg_id
          new_msg_id = @last_msg_id + 4
        end
        
        @last_msg_id = new_msg_id
        Rails.logger.debug "🕒 Generated msg_id: #{new_msg_id} (seconds=#{seconds}, nanoseconds=#{nanoseconds})"
        new_msg_id
      end
    end
  end
end
