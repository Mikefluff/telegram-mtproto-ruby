# frozen_string_literal: true

require 'securerandom'
require 'digest'
require_relative '../connection/tcp_full_connection'
require_relative '../crypto'

module Telegram
  module Senders
    # Encrypted MTProto sender EXACTLY like Telethon MTProtoSender
    class MTProtoEncryptedSender
      def initialize(ip, port, auth_key, time_offset = 0)
        @ip = ip
        @port = port
        @auth_key = auth_key
        @time_offset = time_offset  # Time offset from server like Telethon
        @connection = nil
        @last_msg_id = 0
        session_bytes = SecureRandom.random_bytes(8)
        @session_id = session_bytes.unpack('q<')[0]
        Rails.logger.debug "🔐 Generated session_id: #{@session_id} from bytes: #{session_bytes.unpack('H*')[0]}"
        Rails.logger.debug "⏰ Using time_offset: #{@time_offset} seconds"
        @sequence = 0
        @salt = 0  # Initialize salt to 0 like Telethon
        Rails.logger.debug "🧂 Initialized salt to 0"
      end

      def send(request_body)
        Rails.logger.info "🔐 MTProtoEncryptedSender.send() starting, request_body=#{request_body.length} bytes (#{request_body.class})"
        
        # Ensure request_body is a binary string
        request_body = request_body.force_encoding('ASCII-8BIT') if request_body.is_a?(String)
        
        @connection ||= Telegram::Connection::TcpFullConnection.new(@ip, @port)
        
        Rails.logger.info "🔐 Current TCP connection counter: #{@connection.instance_variable_get(:@send_counter) || 'unknown'}"
        
        # Create encrypted message EXACTLY like Telethon
        msg_id = get_new_msg_id
        seq_no = get_sequence_number(content_related: true)
        
        Rails.logger.info "🔐 Encrypted message params: session_id=#{@session_id}, msg_id=#{msg_id}, seq_no=#{seq_no}, body_len=#{request_body.length}"
        Rails.logger.info "🔐 Auth key length: #{@auth_key.length} bytes"
        Rails.logger.info "🔐 Auth key first 32 bytes: #{@auth_key[0, 32].unpack('H*')[0]}"
        
        # Plain message EXACTLY like Telethon MTProtoState.encrypt_message_data (line 135)
        begin
          # In Telethon: data = struct.pack('<qq', self.salt, self.id) + data
          # where 'data' already contains: msg_id + seq_no + length + body
          
          # First, build the inner data (msg_id + seq_no + length + body)
          inner_data = [msg_id].pack('q<') + 
                      [seq_no].pack('i<') + 
                      [request_body.length].pack('i<') + 
                      request_body
          
          # Then add salt + session_id before it (like Telethon line 135)
          plain_message = [@salt].pack('q<') + [@session_id].pack('q<') + inner_data
          
          Rails.logger.info "🔐 MTProto 2.0 encrypted message structure:"
          Rails.logger.info "  salt: #{@salt} (8 bytes)"
          Rails.logger.info "  session_id: #{@session_id} (8 bytes)"
          Rails.logger.info "  msg_id: #{msg_id} (8 bytes)"
          Rails.logger.info "  seq_no: #{seq_no} (4 bytes)"
          Rails.logger.info "  length: #{request_body.length} (4 bytes)"
          Rails.logger.info "  body: #{request_body.length} bytes"
          Rails.logger.info "  total plain_message: #{plain_message.length} bytes"
          Rails.logger.debug "🔐 Plain message HEX: #{plain_message.unpack('H*')[0]}"
        rescue => e
          Rails.logger.error "❌ Failed to pack encrypted message: #{e.message}"
          Rails.logger.error "   session_id: #{@session_id} (#{@session_id.class})"
          Rails.logger.error "   msg_id: #{msg_id} (#{msg_id.class})"
          Rails.logger.error "   seq_no: #{seq_no} (#{seq_no.class})"
          Rails.logger.error "   body_len: #{request_body.length} (#{request_body.length.class})"
          raise
        end
        
        # Add padding like Telethon (line 136): padding = os.urandom(-(len(data) + 12) % 16 + 12)
        # This ensures minimum 12 bytes padding, aligned to 16-byte boundary
        padding_length = (-(plain_message.length + 12) % 16) + 12
        padding = SecureRandom.random_bytes(padding_length)
        Rails.logger.debug "🔐 Telethon-style padding: message=#{plain_message.length}, padding=#{padding_length}, total=#{plain_message.length + padding_length}"
        
        # Calculate msg_key from auth_key and message+padding (like Telethon line 140-141)
        message_with_padding = plain_message + padding
        msg_key = calculate_msg_key(message_with_padding, true)  # true = from client
        
        # Derive AES key and IV from auth_key and msg_key
        aes_key, aes_iv = derive_aes_key_iv(msg_key, true)
        
        # Encrypt with AES-IGE (message + padding)
        encrypted_data = Telegram::Crypto.encrypt_ige(message_with_padding, aes_key, aes_iv)
        
        # Final message: auth_key_id + msg_key + encrypted_data
        auth_key_id = calculate_auth_key_id
        final_message = [auth_key_id].pack('q<') + msg_key + encrypted_data
        
        Rails.logger.info "🔐 Sending encrypted MTProto: auth_key_id=#{auth_key_id}, msg_id=#{msg_id}, seq_no=#{seq_no}"
        Rails.logger.info "🔐 Final message structure:"
        Rails.logger.info "  auth_key_id: #{auth_key_id} (8 bytes)"
        Rails.logger.info "  msg_key: #{msg_key.unpack('H*')[0]} (16 bytes)"
        Rails.logger.info "  encrypted_data: #{encrypted_data.length} bytes"
        Rails.logger.info "  total: #{final_message.length} bytes"
        Rails.logger.info "🔐 Final message HEX: #{final_message.unpack('H*')[0]}"
        
        @connection.send(final_message)
        
        # Read and decrypt response
        response_body = @connection.recv(timeout: 30)
        decrypt_response(response_body)
      end

      private

      def get_new_msg_id
        # Generate msg_id EXACTLY like Telethon (lines 244-252)
        now = Time.now.to_f  # time.time() equivalent 
        now_adjusted = now + @time_offset  # Use server time_offset like Telethon!
        
        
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

      def get_sequence_number(content_related: false)
        result = @sequence * 2
        result += 1 if content_related
        @sequence += 1 if content_related
        result
      end

      def calculate_auth_key_id
        # auth_key_id = bytes 12-20 of SHA1(auth_key) EXACTLY like Telethon AuthKey (lines 39-42)
        hash = Digest::SHA1.digest(@auth_key)
        # Telethon: aux_hash (8 bytes) + skip(4 bytes) + key_id (8 bytes) = bytes 12-20
        auth_key_id = hash[12, 8].unpack('q<')[0]
        Rails.logger.debug "🔐 Auth key ID calculation (Telethon format):"
        Rails.logger.debug "  auth_key: #{@auth_key.length} bytes"
        Rails.logger.debug "  sha1: #{hash.unpack('H*')[0]}"
        Rails.logger.debug "  aux_hash: #{hash[0, 8].unpack('Q<')[0]} (bytes 0-8)"
        Rails.logger.debug "  skipped: #{hash[8, 4].unpack('H*')[0]} (bytes 8-12)"
        Rails.logger.debug "  auth_key_id: #{auth_key_id} (bytes 12-20)"
        auth_key_id
      end

      def calculate_msg_key(message, from_client)
        # MTProto 2.0 msg_key calculation like Telethon (line 140-144)
        # msg_key_large = SHA256(substr(auth_key, 88+x, 32) + message)
        x = from_client ? 0 : 8
        auth_key_part = @auth_key[88 + x, 32]
        msg_key_large = Digest::SHA256.digest(auth_key_part + message)
        msg_key = msg_key_large[8, 16]  # bytes 8-24 of SHA256
        
        Rails.logger.debug "🔐 Msg key calculation (MTProto 2.0):"
        Rails.logger.debug "  from_client: #{from_client}, x: #{x}"
        Rails.logger.debug "  auth_key_part: #{auth_key_part.unpack('H*')[0][0..20]}..."
        Rails.logger.debug "  message: #{message.length} bytes"
        Rails.logger.debug "  msg_key_large: #{msg_key_large.unpack('H*')[0]}"
        Rails.logger.debug "  msg_key: #{msg_key.unpack('H*')[0]}"
        
        msg_key
      end

      def derive_aes_key_iv(msg_key, from_client)
        # MTProto 2.0 AES key/IV derivation like Telethon _calc_key (lines 100-107)
        x = from_client ? 0 : 8
        sha256a = Digest::SHA256.digest(msg_key + @auth_key[x, 36])
        sha256b = Digest::SHA256.digest(@auth_key[x + 40, 36] + msg_key)
        
        aes_key = sha256a[0, 8] + sha256b[8, 16] + sha256a[24, 8]
        aes_iv = sha256b[0, 8] + sha256a[8, 16] + sha256b[24, 8]
        
        Rails.logger.debug "🔐 AES key/IV derivation (MTProto 2.0):"
        Rails.logger.debug "  from_client: #{from_client}, x: #{x}"
        Rails.logger.debug "  aes_key: #{aes_key.unpack('H*')[0]}"
        Rails.logger.debug "  aes_iv: #{aes_iv.unpack('H*')[0]}"
        
        [aes_key, aes_iv]
      end

      def decrypt_response(response_body)
        return nil if response_body.length < 24  # auth_key_id(8) + msg_key(16)
        
        # Parse response
        offset = 0
        auth_key_id = response_body[offset, 8].unpack('q<')[0]
        offset += 8
        
        msg_key = response_body[offset, 16]
        offset += 16
        
        encrypted_data = response_body[offset..-1]
        
        # Derive decryption key/IV
        aes_key, aes_iv = derive_aes_key_iv(msg_key, false)  # false = from server
        
        # Decrypt
        plain_data = Telegram::Crypto.decrypt_ige(encrypted_data, aes_key, aes_iv)
        
        # Parse decrypted message - MTProto 2.0 structure: salt + session_id + msg_id + seq_no + length + message_data
        offset = 0
        salt = plain_data[offset, 8].unpack('q<')[0]
        offset += 8
        
        session_id = plain_data[offset, 8].unpack('q<')[0]
        offset += 8
        
        msg_id = plain_data[offset, 8].unpack('q<')[0]
        offset += 8
        
        seq_no = plain_data[offset, 4].unpack('i<')[0]
        offset += 4
        
        length = plain_data[offset, 4].unpack('i<')[0]
        offset += 4
        
        message_data = plain_data[offset, length]
        
        Rails.logger.debug "🔓 Decrypted MTProto response: salt=#{salt}, session_id=#{session_id}, msg_id=#{msg_id}, seq_no=#{seq_no}, length=#{length}"
        
        message_data
      end
    end
  end
end
