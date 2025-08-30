module Telegram
  class TLWriter
    def initialize
      @data = ''.b
    end

    def to_s
      @data
    end

    def length
      @data.length
    end

    # Basic TL data types
    def write_int(value, signed: true)
      format = signed ? 'l<' : 'L<'
      @data += [value].pack(format)
    end

    def write_long(value, signed: true)
      format = signed ? 'q<' : 'Q<'
      @data += [value].pack(format)
    end

    def write_int128(value)
      # Convert to bytes in little endian using our existing serialization
      if value.is_a?(Integer)
        # Use the same method as our working serialization
        @data += Telegram::Serialization.serialize_int128(value)
      else
        # Assume it's already bytes
        @data += value
      end
    end

    def write_int256(value)
      # Convert to bytes in little endian using our existing serialization
      if value.is_a?(Integer)
        # Use the same method as our working serialization
        @data += Telegram::Serialization.serialize_int256(value)
      else
        # Assume it's already bytes
        @data += value
      end
    end

    def write_bytes(data)
      @data += data
    end

по    # TL string serialization using our existing method
    def write_string(data)
      @data += Telegram::Serialization.pack_tl_string(data)
    end

    # TL object serialization
    def write_constructor(constructor_id)
      write_int(constructor_id, signed: false)
    end

    # High-level TL objects

    # p_q_inner_data#83c95aec pq:string p:string q:string nonce:int128 server_nonce:int128 new_nonce:int256
    def write_pq_inner_data(pq_bytes, p_bytes, q_bytes, nonce, server_nonce, new_nonce)
      write_constructor(0x83c95aec)
      write_string(pq_bytes)
      write_string(p_bytes) 
      write_string(q_bytes)
      write_int128(nonce)
      write_int128(server_nonce)
      write_int256(new_nonce)
    end

    # req_DH_params#d712e4be nonce:int128 server_nonce:int128 p:string q:string public_key_fingerprint:long encrypted_data:string
    def write_req_dh_params(nonce, server_nonce, p_bytes, q_bytes, fingerprint, encrypted_data)
      write_constructor(0xd712e4be)
      write_int128(nonce)
      write_int128(server_nonce)
      write_string(p_bytes)
      write_string(q_bytes)
      write_long(fingerprint, signed: true)
      write_string(encrypted_data)
    end

    # client_DH_inner_data#6643b654 nonce:int128 server_nonce:int128 retry_id:long g_b:string
    def write_client_dh_inner_data(nonce, server_nonce, retry_id, g_b_bytes)
      write_constructor(0x6643b654)
      write_int128(nonce)
      write_int128(server_nonce)
      write_long(retry_id, signed: true)
      write_string(g_b_bytes)
    end

    # set_client_DH_params#f5045f1f nonce:int128 server_nonce:int128 encrypted_data:string
    def write_set_client_dh_params(nonce, server_nonce, encrypted_data)
      write_constructor(0xf5045f1f)
      write_int128(nonce)
      write_int128(server_nonce)
      write_string(encrypted_data)
    end
  end
end
