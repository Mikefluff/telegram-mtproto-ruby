# frozen_string_literal: true

module Telegram
  # Ruby port of Telethon's BinaryReader
  # Based on telethon/extensions/binaryreader.py
  class BinaryReader
    def initialize(data)
      @stream = data || ''
      @position = 0
      @last = nil  # Should come in handy to spot -404 errors
    end

    # All numbers are written as little endian.
    # https://core.telegram.org/mtproto
    def read_byte
      raise BufferError.new("No more data left to read (need 1, got 0)") if @position >= @stream.length
      value = @stream[@position].unpack1('C')
      @position += 1
      value
    end

    def read_int(signed: true)
      length = 4
      if @position + length > @stream.length
        raise BufferError.new("No more data left to read (need #{length}, got #{@stream.length - @position})")
      end
      
      format = signed ? 'l<' : 'L<'
      value = @stream[@position, length].unpack1(format)
      @position += length
      value
    end

    def read_long(signed: true)
      length = 8
      if @position + length > @stream.length
        raise BufferError.new("No more data left to read (need #{length}, got #{@stream.length - @position})")
      end
      
      format = signed ? 'q<' : 'Q<'
      value = @stream[@position, length].unpack1(format)
      @position += length
      value
    end

    def read(length)
      if length >= 0
        if @position + length > @stream.length
          raise BufferError.new("No more data left to read (need #{length}, got #{@stream.length - @position})")
        end
        result = @stream[@position, length]
        @position += length
      else
        result = @stream[@position..-1]
        @position += result.length
      end
      
      @last = result
      result
    end

    # Telegram-specific methods

    def tgread_bytes
      # Reads a Telegram-encoded byte array, without the need of specifying its length.
      first_byte = read_byte
      
      if first_byte == 254
        # Long format: 254 + 3 bytes for length
        length = read_byte | (read_byte << 8) | (read_byte << 16)
        padding = length % 4
      else
        # Short format: first byte is length
        length = first_byte
        padding = (length + 1) % 4
      end

      data = read(length)
      if padding > 0
        padding = 4 - padding
        read(padding)  # Skip padding
      end

      data
    end

    def tgread_string
      # Reads a Telegram-encoded string.
      tgread_bytes.force_encoding('UTF-8')
    end

    def tgread_bool
      # Reads a Telegram boolean value.
      value = read_int(signed: false)
      case value
      when 0x997275b5  # boolTrue
        true
      when 0xbc799737  # boolFalse
        false
      else
        raise "Invalid boolean code #{value.to_s(16)}"
      end
    end

    def tgread_object
      # Reads a Telegram object.
      constructor_id = read_int(signed: false)
      
      case constructor_id
      when 0xb5890dba  # server_DH_inner_data
        tgread_server_dh_inner_data
      when 0x997275b5  # boolTrue
        true
      when 0xbc799737  # boolFalse
        false
      when 0x1cb5c415  # Vector
        count = read_int(signed: false)
        (0...count).map { tgread_object }
      else
        raise "Unknown TL constructor: 0x#{constructor_id.to_s(16)}"
      end
    end

    def tell_position
      @position
    end

    def seek(offset)
      @position = offset
    end

    private

    def tgread_server_dh_inner_data
      # server_DH_inner_data#b5890dba nonce:int128 server_nonce:int128 g:int dh_prime:string g_a:string server_time:int
      nonce = read(16)
      server_nonce = read(16)
      g = read_int(signed: false)
      dh_prime = tgread_bytes
      g_a = tgread_bytes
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

  class BufferError < StandardError; end
end
