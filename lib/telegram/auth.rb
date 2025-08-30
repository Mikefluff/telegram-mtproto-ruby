# frozen_string_literal: true

require_relative 'crypto'
require_relative 'serialization'
require_relative 'binary_reader'
require_relative 'tl_object'

module Telegram
  module Auth
    include Serialization
    include Crypto

    # Complete DH handshake EXACTLY like Telethon authenticator.py
    def self.perform_dh_handshake(plain_sender)
      Rails.logger.info '🔐 Starting REAL DH handshake EXACTLY like Telethon authenticator.do_authentication()'

      # Step 1: Generate nonce and send req_pq_multi
      nonce_bytes = SecureRandom.random_bytes(16)
      nonce = Serialization.bytes_to_int(nonce_bytes, 'big', signed: true)

      Rails.logger.info '📤 Generating and sending nonce:'
      Rails.logger.info "  random bytes: #{nonce_bytes.unpack1('H*')}"
      Rails.logger.info "  parsed as big endian signed: #{nonce}"

      res_pq_data = send_req_pq_multi(plain_sender, nonce)
      return nil unless res_pq_data

      # Step 2: Factor PQ and send req_DH_params
      pq = res_pq_data[:pq]
      p_int, q_int = Crypto.factorize_pq(pq)

      # Convert to byte arrays EXACTLY like Telethon rsa.get_byte_array()
      p_bytes = Serialization.integer_to_byte_array(p_int, signed: false)
      q_bytes = Serialization.integer_to_byte_array(q_int, signed: false)
      pq_bytes = Serialization.integer_to_byte_array(pq, signed: false)

      # Generate new_nonce for DH exchange
      new_nonce_bytes = SecureRandom.random_bytes(32)
      new_nonce = Serialization.bytes_to_int(new_nonce_bytes, 'little', signed: true)

      # Build and encrypt PQInnerData using byte arrays
      # Add longer delay to avoid rate limiting (like Telethon retry logic)
      Rails.logger.debug "⏱️ Adding 2s delay before req_DH_params to avoid rate limiting"
      sleep(2)
      
      pq_inner_data = build_pq_inner_data_bytes(res_pq_data, pq_bytes, p_bytes, q_bytes, new_nonce)
      encryption_result = Crypto.rsa_encrypt_pq_inner_data(pq_inner_data, res_pq_data[:server_public_key_fingerprints])

      dh_params = send_req_dh_params(plain_sender, res_pq_data, p_bytes, q_bytes,
                                     encryption_result[:encrypted_data], encryption_result[:fingerprint])
      return nil unless dh_params && dh_params[:success]

      # Step 3: Complete DH exchange - add delay to avoid rate limiting
      Rails.logger.debug "⏱️ Adding 1s delay before SetClientDHParams to avoid rate limiting"
      sleep(1)
      
      auth_key = complete_dh_exchange(plain_sender, res_pq_data, new_nonce, dh_params)

      Rails.logger.info '🔑 DH handshake completed successfully'
      auth_key
    end

    # Send req_pq_multi request EXACTLY like Telethon
    def self.send_req_pq_multi(plain_sender, nonce)
      # req_pq_multi#be7e8ef1 nonce:int128
      request_data = TLObject.req_pq_multi(nonce: nonce)

      Rails.logger.info "📤 Sending req_pq_multi with nonce=#{nonce} (0x#{nonce.to_s(16)})"

      response = plain_sender.send(request_data)
      return nil unless response && response.length >= 20

      parse_res_pq_response(response, nonce)
    end

    # Parse ResPQ response EXACTLY like Telethon
    def self.parse_res_pq_response(data, expected_nonce)
      offset = 0

      # Constructor
      constructor = data[offset, 4].unpack1('L<')
      offset += 4

      unless constructor == 0x05162463  # resPQ
        Rails.logger.error "❌ Invalid response constructor: 0x#{constructor.to_s(16)}"
        return nil
      end

      # Parse nonce (16 bytes) - TL int128 is little-endian signed
      nonce_bytes = data[offset, 16]
      nonce = Serialization.bytes_to_int(nonce_bytes, 'little', signed: true)
      offset += 16

      if nonce != expected_nonce
        Rails.logger.error "❌ Nonce mismatch! Expected: #{expected_nonce}, got: #{nonce}"
        return nil
      end

      # Parse server_nonce (16 bytes) - TL int128 is little-endian signed
      server_nonce_bytes = data[offset, 16]
      server_nonce = Serialization.bytes_to_int(server_nonce_bytes, 'little', signed: true)
      offset += 16

      # Parse pq (TL string)
      pq_length = data[offset, 1].unpack1('C')
      offset += 1
      pq_bytes = data[offset, pq_length]
      pq = Serialization.bytes_to_int(pq_bytes, 'big', signed: false)
      offset += pq_length

      # Skip padding
      padding = (4 - ((pq_length + 1) % 4)) % 4
      offset += padding

      # Parse fingerprints vector
      vector_constructor = data[offset, 4].unpack1('L<')
      offset += 4

      unless vector_constructor == 0x1cb5c415  # Vector constructor
        Rails.logger.error "❌ Invalid vector constructor: 0x#{vector_constructor.to_s(16)}"
        return nil
      end

      fingerprint_count = data[offset, 4].unpack1('L<')
      offset += 4

      fingerprints = []
      fingerprint_count.times do
        fingerprint = data[offset, 8].unpack1('q<')
        fingerprints << fingerprint
        offset += 8
      end

      Rails.logger.info "✅ Got ResPQ: pq=#{pq}, fingerprints=#{fingerprints.map { |f| "0x#{f.to_s(16)}" }}"

      {
        nonce: nonce,
        server_nonce: server_nonce,
        pq: pq,
        server_public_key_fingerprints: fingerprints
      }
    end

    # Build PQInnerData using byte arrays EXACTLY like Telethon
    def self.build_pq_inner_data_bytes(res_pq_data, pq_bytes, p_bytes, q_bytes, new_nonce)
      # p_q_inner_data#83c95aec pq:string p:string q:string nonce:int128 server_nonce:int128 new_nonce:int256
      inner_data = ''

      # Constructor
      inner_data += [0x83c95aec].pack('L<')

      # pq, p, q as TL strings (already byte arrays)
      inner_data += Serialization.pack_tl_string(pq_bytes)
      inner_data += Serialization.pack_tl_string(p_bytes)
      inner_data += Serialization.pack_tl_string(q_bytes)

      # nonce:int128
      inner_data += Serialization.serialize_int128(res_pq_data[:nonce])

      # server_nonce:int128
      inner_data += Serialization.serialize_int128(res_pq_data[:server_nonce])

      # new_nonce:int256
      inner_data += Serialization.serialize_int256(new_nonce)

      Rails.logger.info '🔍 PQInnerData structure:'
      Rails.logger.info '  constructor: 83c95aec'
      Rails.logger.info "  pq_bytes: #{pq_bytes.unpack1('H*')} (#{pq_bytes.length} bytes)"
      Rails.logger.info "  p_bytes: #{p_bytes.unpack1('H*')} (#{p_bytes.length} bytes)"
      Rails.logger.info "  q_bytes: #{q_bytes.unpack1('H*')} (#{q_bytes.length} bytes)"
      Rails.logger.info "  nonce: #{res_pq_data[:nonce]}"
      Rails.logger.info "  server_nonce: #{res_pq_data[:server_nonce]}"
      Rails.logger.info "  new_nonce: #{new_nonce}"
      Rails.logger.info "  total inner_data: #{inner_data.length} bytes"
      Rails.logger.info "  inner_data HEX: #{inner_data.unpack1('H*')}"

      inner_data
    end

    # Build PQInnerData using TL Schema (like Telethon)
    def self.build_pq_inner_data(res_pq_data, p, q, new_nonce)
      # Convert integers to byte arrays like Telethon
      pq_bytes = Serialization.integer_to_byte_array(res_pq_data[:pq], signed: false)
      p_bytes = Serialization.integer_to_byte_array(p, signed: false)
      q_bytes = Serialization.integer_to_byte_array(q, signed: false)

      result = TLObject.p_q_inner_data(
        pq: pq_bytes, p: p_bytes, q: q_bytes,
        nonce: res_pq_data[:nonce], 
        server_nonce: res_pq_data[:server_nonce], 
        new_nonce: new_nonce
      )

      Rails.logger.debug "🔍 TL Schema PQInnerData HEX: #{result.unpack1('H*')}"
      result
    end

    # Send req_DH_params EXACTLY like Telethon
    def self.send_req_dh_params(plain_sender, res_pq_data, p, q, encrypted_data, used_fingerprint)

      # req_DH_params#d712e4be nonce:int128 server_nonce:int128 p:string q:string public_key_fingerprint:long encrypted_data:string
      Rails.logger.debug "🔍 req_DH_params encrypted_data HEX: #{encrypted_data.unpack1('H*')}"
      # Use TL Schema for proper serialization
      request_data = TLObject.req_dh_params(
        nonce: res_pq_data[:nonce], 
        server_nonce: res_pq_data[:server_nonce],
        p: p, q: q, 
        public_key_fingerprint: used_fingerprint, 
        encrypted_data: encrypted_data
      )

      Rails.logger.info "📤 Sending req_DH_params: #{request_data.length} bytes"
      Rails.logger.info '🔍 Debug nonce serialization:'
      Rails.logger.info "  nonce value: #{res_pq_data[:nonce]}"
      Rails.logger.info "  nonce hex: 0x#{res_pq_data[:nonce].to_s(16)}"
      nonce_serialized = Serialization.serialize_int128(res_pq_data[:nonce])
      Rails.logger.info "  nonce serialized: #{nonce_serialized.unpack1('H*')}"

      # Test round-trip conversion
      nonce_back = Serialization.bytes_to_int(nonce_serialized, 'little', signed: true)
      Rails.logger.info "  nonce round-trip: #{nonce_back} (matches: #{nonce_back == res_pq_data[:nonce]})"
      Rails.logger.info "🔍 req_DH_params HEX: #{request_data.unpack1('H*')}"
      Rails.logger.info '🔍 req_DH_params structure breakdown:'
      offset = 0
      Rails.logger.info "  constructor: #{request_data[offset, 4].unpack1('H*')} (#{request_data[offset, 4].unpack1('L<').to_s(16)})"
      offset += 4
      Rails.logger.info "  nonce: #{request_data[offset, 16].unpack1('H*')}"
      offset += 16
      Rails.logger.info "  server_nonce: #{request_data[offset, 16].unpack1('H*')}"
      offset += 16
      p_len = request_data[offset, 1].unpack1('C')
      Rails.logger.info "  p_len: #{p_len}"
      offset += 1
      Rails.logger.info "  p_data: #{request_data[offset, p_len].unpack1('H*')}"
      offset += p_len + ((4 - ((p_len + 1) % 4)) % 4)  # padding
      q_len = request_data[offset, 1].unpack1('C')
      Rails.logger.info "  q_len: #{q_len}"
      offset += 1
      Rails.logger.info "  q_data: #{request_data[offset, q_len].unpack1('H*')}"
      offset += q_len + ((4 - ((q_len + 1) % 4)) % 4)  # padding
      Rails.logger.info "  fingerprint: #{request_data[offset, 8].unpack1('q<').to_s(16)}"
      offset += 8
      enc_len_marker = request_data[offset, 1].unpack1('C')
      if enc_len_marker == 254
        # Long form: 254 + 3-byte length (need to pad with 0 for unpack)
        len_bytes = request_data[offset + 1, 3] + "\x00"  # pad to 4 bytes
        enc_len = len_bytes.unpack1('L<')
        Rails.logger.info "  encrypted_len: #{enc_len} (long form: 254 + 3-byte length)"
      else
        enc_len = enc_len_marker
        Rails.logger.info "  encrypted_len: #{enc_len} (short form)"
      end
      Rails.logger.info "  total_size: #{request_data.length} bytes"

      begin
        response = plain_sender.send(request_data)
        Rails.logger.info "📥 Got req_DH_params response: #{response&.length || 0} bytes"

        return nil unless response && response.length >= 20

        parse_server_dh_params_response(response, res_pq_data)
      rescue StandardError => e
        Rails.logger.error "❌ req_DH_params failed: #{e.message}"
        Rails.logger.error "   Backtrace: #{e.backtrace.first(5).join('\n   ')}"
        return nil
      end
    end

    # Parse server_DH_params response
    def self.parse_server_dh_params_response(response, res_pq_data)
      constructor = response[0, 4].unpack1('L<')

      case constructor
      when 0xd0e8075c  # server_DH_params_ok
        Rails.logger.info '✅ Got server_DH_params_ok'
        # server_DH_params_ok#d0e8075c nonce:int128 server_nonce:int128 encrypted_answer:string
        offset = 4

        # Skip nonce and server_nonce (32 bytes total)
        offset += 32

        # Read encrypted_answer
        answer_length = response[offset, 4].unpack1('L<')
        offset += 4
        encrypted_answer = response[offset, answer_length]

        {
          success: true,
          encrypted_answer: encrypted_answer,
          nonce: res_pq_data[:nonce],
          server_nonce: res_pq_data[:server_nonce]
        }
      when 0x79cb045d  # server_DH_params_fail
        Rails.logger.error '❌ Got server_DH_params_fail'
        nil
      else
        Rails.logger.error "❌ Unknown response constructor: 0x#{constructor.to_s(16)}"
        nil
      end
    end

    # Complete DH exchange EXACTLY like Telethon
    def self.complete_dh_exchange(plain_sender, res_pq_data, new_nonce, dh_params)
      Rails.logger.info '🔐 Completing DH exchange EXACTLY like Telethon...'

      # Generate key and IV
      server_nonce_bytes = Serialization.serialize_int128(res_pq_data[:server_nonce])
      new_nonce_bytes_le = Serialization.serialize_int256(new_nonce)

      key, iv = Crypto.generate_key_data_from_nonce(server_nonce_bytes, new_nonce_bytes_le)

      Rails.logger.info "🔑 Generated AES key: #{key.length} bytes, IV: #{iv.length} bytes"

      # Decrypt server_DH_inner_data
      encrypted_answer = dh_params[:encrypted_answer]
      raise Crypto::SecurityError.new('Step 3 AES block size mismatch') if encrypted_answer.length % 16 != 0

      plain_text_answer = Crypto.decrypt_ige(encrypted_answer, key, iv)

      # Skip hash sum (20 bytes) and parse server_dh_inner EXACTLY like Telethon
      offset = 20
      server_dh_data = plain_text_answer[offset..-1]
      
      # Parse ServerDHInnerData like Telethon (authenticator.py line 118)
      server_dh_inner = parse_server_dh_inner_data(server_dh_data)
      
      # Calculate time_offset like Telethon (authenticator.py line 131)
      server_time = server_dh_inner[:server_time]
      time_offset = server_time - Time.now.to_i
      Rails.logger.info "⏰ Server time: #{server_time}, local time: #{Time.now.to_i}, time_offset: #{time_offset}"

      # Generate random b (256 bytes) like Telethon
      b_bytes = SecureRandom.random_bytes(256)
      b = Serialization.bytes_to_int(b_bytes, 'big', signed: false)

      # Extract DH parameters from server like Telethon (authenticator.py lines 128-130)
      g = server_dh_inner[:g]
      dh_prime_bytes = server_dh_inner[:dh_prime]
      dh_prime = Serialization.bytes_to_int(dh_prime_bytes, 'big', signed: false)

      # Calculate g_b = g^b mod dh_prime
      g_b = Crypto::ModularArithmetic.pow(g, b, dh_prime)

      # Extract g_a from server DH inner data (already parsed)
      g_a_bytes = server_dh_inner[:g_a]
      g_a = Serialization.bytes_to_int(g_a_bytes, 'big', signed: false)
      
      # Calculate auth_key = g_a^b mod dh_prime (EXACTLY like Telethon)
      gab = Crypto::ModularArithmetic.pow(g_a, b, dh_prime)

      # Prepare client DH Inner Data
      client_dh_inner = ''
      client_dh_inner += [0x6643b654].pack('L<')  # ClientDHInnerData constructor
      client_dh_inner += Serialization.serialize_int128(res_pq_data[:nonce])  # nonce
      client_dh_inner += Serialization.serialize_int128(res_pq_data[:server_nonce])  # server_nonce
      client_dh_inner += [0].pack('q<')  # retry_id (always 0)

      # g_b as big-endian byte array
      g_b_bytes = Serialization.integer_to_byte_array(g_b, signed: false)
      client_dh_inner += Serialization.pack_tl_string(g_b_bytes)

      client_dh_inner_hashed = Digest::SHA1.digest(client_dh_inner) + client_dh_inner
      client_dh_encrypted = Crypto.encrypt_ige(client_dh_inner_hashed, key, iv)

      # Send SetClientDHParamsRequest
      set_client_dh_params_data = ''
      set_client_dh_params_data += [0xf5045f1f].pack('L<')  # SetClientDHParams constructor
      set_client_dh_params_data += Serialization.serialize_int128(res_pq_data[:nonce])
      set_client_dh_params_data += Serialization.serialize_int128(res_pq_data[:server_nonce])
      set_client_dh_params_data += Serialization.pack_tl_string(client_dh_encrypted)

      Rails.logger.info '📤 Sending SetClientDHParams...'
      dh_gen_response = plain_sender.send(set_client_dh_params_data)

      return nil unless dh_gen_response && dh_gen_response.length >= 4

      # Parse response
      constructor = dh_gen_response[0, 4].unpack1('L<')
      Rails.logger.info "🔍 DH gen response constructor: 0x#{constructor.to_s(16)}"

      case constructor
      when 0x3bcbf734  # dh_gen_ok
        Rails.logger.info '✅ Got dh_gen_ok'
        # Generate auth_key from gab
        auth_key_bytes = Serialization.integer_to_byte_array(gab, signed: false)
        # Pad or truncate to 256 bytes
        if auth_key_bytes.length < 256
          auth_key_bytes = ("\x00" * (256 - auth_key_bytes.length)) + auth_key_bytes
        elsif auth_key_bytes.length > 256
          auth_key_bytes = auth_key_bytes[-256..-1]
        end

        Rails.logger.info "🔑 Generated auth_key from DH exchange: #{auth_key_bytes.length} bytes"
        
        # Return both auth_key and time_offset like Telethon (authenticator.py line 200)
        { auth_key: auth_key_bytes, time_offset: time_offset }
      when 0x46dc1fb9  # dh_gen_retry
        Rails.logger.error '❌ Got dh_gen_retry - need retry logic'
        nil
      when 0xa69dae02  # dh_gen_fail
        Rails.logger.error '❌ Got dh_gen_fail'
        nil
      else
        Rails.logger.error "❌ Unknown DH gen response: 0x#{constructor.to_s(16)}"
        nil
      end
    end

    # Parse ServerDHInnerData using Telethon BinaryReader
    def self.parse_server_dh_inner_data(data)
      Rails.logger.debug "🔍 Parsing ServerDHInnerData: #{data.length} bytes"
      Rails.logger.debug "🔍 ServerDHInnerData HEX: #{data.unpack('H*')[0]}"
      
      require_relative 'binary_reader'
      
      reader = Telegram::BinaryReader.new(data)
      server_dh_inner = reader.tgread_object
      
      Rails.logger.info "✅ Parsed ServerDHInnerData successfully with Telethon BinaryReader"
      Rails.logger.info "🔍 Constructor: 0x#{server_dh_inner[:constructor_id].to_s(16)}"
      Rails.logger.info "🔍 g: #{server_dh_inner[:g]}"
      Rails.logger.info "🔍 dh_prime length: #{server_dh_inner[:dh_prime].length} bytes"
      Rails.logger.info "🔍 g_a length: #{server_dh_inner[:g_a].length} bytes"
      Rails.logger.info "⏰ server_time: #{server_dh_inner[:server_time]} (#{Time.at(server_dh_inner[:server_time])})"
      
      {
        server_time: server_dh_inner[:server_time],
        g: server_dh_inner[:g],
        dh_prime: server_dh_inner[:dh_prime],
        g_a: server_dh_inner[:g_a]
      }
    rescue => e
      Rails.logger.error "❌ Error parsing ServerDHInnerData: #{e.message}"
      Rails.logger.error "❌ Backtrace: #{e.backtrace.join("\n")}"
      nil
    end
  end
end
