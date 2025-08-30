module Telegram
  class TLSchema
    attr_reader :constructors, :functions

    def initialize
      @constructors = {}
      @functions = {}
      load_schemas
    end

    def load_schemas
      # Load mtproto.tl
      mtproto_path = File.join(File.dirname(__FILE__), 'tl/mtproto.tl')
      api_path = File.join(File.dirname(__FILE__), 'tl/api.tl')
      
      parse_tl_file(mtproto_path) if File.exist?(mtproto_path)
      parse_tl_file(api_path) if File.exist?(api_path)
    end

    def parse_tl_file(path)
      File.readlines(path).each do |line|
        line = line.strip
        next if line.empty? || line.start_with?('//') || line.start_with?('---')
        
        parse_tl_line(line)
      end
    end

    def parse_tl_line(line)
      # Parse TL definitions like:
      # p_q_inner_data#83c95aec pq:string p:string q:string nonce:int128 server_nonce:int128 new_nonce:int256 = P_Q_inner_data;
      # req_DH_params#d712e4be nonce:int128 server_nonce:int128 p:string q:string public_key_fingerprint:long encrypted_data:string = Server_DH_Params;
      
      return unless line.include?('#') && line.include?('=')
      
      parts = line.split('=')
      return if parts.length != 2
      
      left = parts[0].strip
      result_type = parts[1].strip.gsub(';', '')
      
      # Extract constructor name and ID
      if left =~ /^([^#]+)#([0-9a-fA-F]+)\s+(.*)$/
        constructor_name = $1.strip
        constructor_id = $2.hex
        params_str = $3.strip
        
        # Remove generic type parameters {X:Type} from params
        params_str = params_str.gsub(/\{[^}]+\}\s*/, '')
        
        # Parse parameters
        params = parse_parameters(params_str)
        
        constructor_info = {
          name: constructor_name,
          id: constructor_id,
          params: params,
          result_type: result_type
        }
        
        @constructors[constructor_id] = constructor_info
        @constructors[constructor_name] = constructor_info
        
        Rails.logger.debug "📋 Loaded TL constructor: #{constructor_name}##{constructor_id.to_s(16)} -> #{result_type}"
      end
    end

    def parse_parameters(params_str)
      return [] if params_str.empty?
      
      params = []
      # Split carefully to handle flags.X?type syntax
      parts = params_str.split(/\s+/)
      
      parts.each do |part|
        next if part.empty?
        
        if part.include?(':')
          name, type = part.split(':', 2)
          
          # Check if this is a flags.X?type optional parameter
          if type.match(/^flags\.(\d+)\?(.+)$/)
            flag_bit = $1.to_i
            actual_type = $2
            params << { 
              name: name, 
              type: actual_type, 
              optional: true, 
              flag_bit: flag_bit 
            }
          else
            params << { 
              name: name, 
              type: type, 
              optional: false 
            }
          end
        end
      end
      
      params
    end

    def get_constructor(name_or_id)
      @constructors[name_or_id]
    end

    def get_constructor_id(name)
      constructor = @constructors[name]
      constructor ? constructor[:id] : nil
    end
  end
end
