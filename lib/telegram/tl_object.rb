require_relative 'tl_schema'
require_relative 'serialization'

module Telegram
  class TLObject
    include Serialization

    @@schema = nil

    def self.schema
      @@schema ||= TLSchema.new
    end

    def self.serialize(constructor_name, **params)
      constructor = schema.get_constructor(constructor_name)
      raise "Unknown TL constructor: #{constructor_name}" unless constructor

      data = ''.b
      
      # Write constructor ID
      data += [constructor[:id]].pack('L<')
      
      # Calculate flags value first
      flags_value = 0
      constructor[:params].each do |param_def|
        if param_def[:optional] && param_def[:flag_bit]
          param_name = param_def[:name].to_sym
          param_value = params[param_name]
          if param_value && param_value != false
            flags_value |= (1 << param_def[:flag_bit])
          end
        end
      end
      
      # Write parameters in order defined in schema
      constructor[:params].each do |param_def|
        param_name = param_def[:name].to_sym
        param_type = param_def[:type]
        param_value = params[param_name]
        
        # Handle flags parameter specially
        if param_name == :flags
          data += [flags_value].pack('L<')
          next
        end
        
        # Skip optional parameters if not provided or flag bit not set
        if param_def[:optional]
          if param_def[:flag_bit]
            # Check if flag bit is set
            flag_set = (flags_value & (1 << param_def[:flag_bit])) != 0
            next unless flag_set && param_value
          else
            next unless param_value
          end
        else
          # Required parameter
          raise "Missing required parameter: #{param_name}" if param_value.nil?
        end
        
        data += serialize_param(param_value, param_type)
      end
      
      data
    end

    def self.serialize_param(value, type)
      case type
      when 'int'
        [value].pack('l<')
      when 'long' 
        [value].pack('q<')
      when 'int128'
        Serialization.serialize_int128(value)
      when 'int256'
        Serialization.serialize_int256(value)
      when 'string'
        Serialization.pack_tl_string(value)
      when 'bytes'
        Serialization.pack_tl_string(value)
      else
        if type.start_with?('Vector<')
          # Handle vectors
          Serialization.pack_tl_string(value) # Simplified for now
        elsif value.is_a?(String) && value.encoding == Encoding::ASCII_8BIT
          # Already serialized TL object - use as-is
          value
        else
          # Try to serialize as nested TL object
          if schema.get_constructor(type)
            # It's a known TL type, serialize it
            serialize(type, **value)
          else
            # Unknown type, try as bytes
            Serialization.pack_tl_string(value.to_s)
          end
        end
      end
    end

    # Convenience methods for common MTProto objects
    def self.req_pq_multi(nonce:)
      serialize('req_pq_multi', nonce: nonce)
    end
    
    def self.p_q_inner_data(pq:, p:, q:, nonce:, server_nonce:, new_nonce:)
      serialize('p_q_inner_data', 
                pq: pq, p: p, q: q, 
                nonce: nonce, server_nonce: server_nonce, new_nonce: new_nonce)
    end

    def self.req_dh_params(nonce:, server_nonce:, p:, q:, public_key_fingerprint:, encrypted_data:)
      serialize('req_DH_params',
                nonce: nonce, server_nonce: server_nonce,
                p: p, q: q, 
                public_key_fingerprint: public_key_fingerprint,
                encrypted_data: encrypted_data)
    end

    def self.client_dh_inner_data(nonce:, server_nonce:, retry_id:, g_b:)
      serialize('client_DH_inner_data',
                nonce: nonce, server_nonce: server_nonce,
                retry_id: retry_id, g_b: g_b)
    end

    def self.set_client_dh_params(nonce:, server_nonce:, encrypted_data:)
      serialize('set_client_DH_params',
                nonce: nonce, server_nonce: server_nonce,
                encrypted_data: encrypted_data)
    end
  end
end
