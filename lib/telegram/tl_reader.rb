# frozen_string_literal: true

module Telegram
  # Simple TL (Type Language) binary reader for Telegram MTProto
  # Based on Telethon's BinaryReader
  class TLReader
    def initialize(data)
      @data = data || ''
      @position = 0
    end

    def read_byte
      if @position >= @data.length
        raise "Not enough data for byte at position #{@position} (total: #{@data.length})"
      end
      value = @data[@position].unpack1('C')
      @position += 1
      value
    end

    def read_int(signed: true)
      if @position + 4 > @data.length
        raise "Not enough data for int at position #{@position} (need 4, have #{@data.length - @position})"
      end
      format = signed ? 'l<' : 'L<'
      value = @data[@position, 4].unpack1(format)
      @position += 4
      value
    end

    def read_long(signed: true)
      if @position + 8 > @data.length
        raise "Not enough data for long at position #{@position} (need 8, have #{@data.length - @position})"
      end
      format = signed ? 'q<' : 'Q<'
      value = @data[@position, 8].unpack1(format)
      @position += 8
      value
    end

    def read_int128
      if @position + 16 > @data.length
        raise "Not enough data for int128 at position #{@position} (need 16, have #{@data.length - @position})"
      end
      @data[@position, 16].tap { @position += 16 }
    end

    def read_string
      # TL string format: length + data + padding
      if @position >= @data.length
        raise "Not enough data for string length"
      end

      length_byte = read_byte
      puts "TL_DEBUG: read length_byte: #{length_byte} at position #{@position - 1}"
      
      if length_byte == 254
        # Long string format: 254 + 3 bytes length + data + padding
        if @position + 3 > @data.length
          raise "Not enough data for long string length"
        end
        
        length_bytes = @data[@position, 3]
        puts "TL_DEBUG: long string length_bytes: #{length_bytes.unpack('H*')[0]}"
        length = length_bytes.unpack1('V') & 0xffffff
        @position += 3
        puts "TL_DEBUG: long string length: #{length}"
        padding = (4 - (length % 4)) % 4
        puts "TL_DEBUG: long string padding: #{padding}"
      else
        # Short string format: 1 byte length + data + padding
        length = length_byte
        puts "TL_DEBUG: short string length: #{length}"
        padding = (4 - ((length + 1) % 4)) % 4
        puts "TL_DEBUG: short string padding: #{padding}"
      end

      if @position + length > @data.length
        raise "Not enough data for string content: need #{length}, have #{@data.length - @position}"
      end

      data = @data[@position, length]
      @position += length + padding
      data
    end

    def read_tl_object
      constructor_id = read_int(signed: false)
      
      case constructor_id
      when 0xb5890dba  # server_DH_inner_data
        read_server_dh_inner_data
      else
        raise "Unknown TL constructor: 0x#{constructor_id.to_s(16)}"
      end
    end

    private

    def read_server_dh_inner_data
      # server_DH_inner_data#b5890dba nonce:int128 server_nonce:int128 g:int dh_prime:string g_a:string server_time:int
      nonce = read_int128
      server_nonce = read_int128
      g = read_int(signed: false)
      dh_prime = read_string
      g_a = read_string
      server_time = read_int(signed: true)

      {
        constructor_id: 0xb5890dba,
        nonce: nonce,
        server_nonce: server_nonce,
        g: g,
        dh_prime: dh_prime,
        g_a: g_a,
        server_time: server_time
      }
    end
  end
end
