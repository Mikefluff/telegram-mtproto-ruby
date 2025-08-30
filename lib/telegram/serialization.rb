# frozen_string_literal: true

module Telegram
  module Serialization
    # Convert integer to big-endian byte array EXACTLY like Telethon
    def self.integer_to_byte_array(value, signed: true)
      return "\x00".force_encoding('ASCII-8BIT') if value == 0

      # Handle negative numbers with two's complement
      if signed && value < 0
        # Calculate the minimum number of bits needed
        bits_needed = (value.abs - 1).bit_length + 1
        # Round up to next byte boundary
        byte_length = (bits_needed + 7) / 8
        # Convert to unsigned using two's complement
        value = (1 << (byte_length * 8)) + value
      end

      # Convert to hex and ensure even length
      hex = value.to_s(16)
      hex = '0' + hex if hex.length.odd?

      # Convert hex to bytes (big-endian)
      bytes = [hex].pack('H*')
      bytes.force_encoding('ASCII-8BIT')
    end

    # Convert bytes to integer EXACTLY like Python's int.from_bytes
    def self.bytes_to_int(bytes, byteorder, signed: false)
      bytes = bytes.force_encoding('ASCII-8BIT')

      if byteorder == 'little'
        bytes = bytes.reverse
      elsif byteorder != 'big'
        raise ArgumentError, "byteorder must be 'big' or 'little'"
      end

      # Convert to integer (always unsigned first)
      value = bytes.unpack1('H*').to_i(16)

      # Handle signed conversion
      if signed && bytes.length > 0
        sign_bit = 1 << ((bytes.length * 8) - 1)
        value -= (1 << (bytes.length * 8)) if value >= sign_bit
      end

      value
    end

    # Serialize int128 to little endian bytes EXACTLY like Telethon
    def self.serialize_int128(value)
      # EXACTLY copy Python's int.to_bytes(16, 'little', signed=True) logic
      if value < 0
        # Convert negative to unsigned (two's complement)
        value = (1 << 128) + value
      end

      # Split into two 64-bit parts for little endian
      low = value & 0xFFFFFFFFFFFFFFFF
      high = (value >> 64) & 0xFFFFFFFFFFFFFFFF

      # Pack as two little-endian 64-bit integers
      [low, high].pack('Q<Q<')
    end

    # Serialize int256 to little endian bytes EXACTLY like Telethon
    def self.serialize_int256(value)
      # int256 = 32 bytes little-endian signed integer
      # EXACTLY like Python's int.to_bytes(32, 'little', signed=True)
      if value < 0
        # Handle negative numbers (two's complement for 256-bit)
        value = (1 << 256) + value
      end

      # Split into four 64-bit parts for little endian
      parts = []
      4.times do
        parts << (value & 0xFFFFFFFFFFFFFFFF)
        value >>= 64
      end

      # Pack as four little-endian 64-bit integers
      parts.pack('Q<Q<Q<Q<')
    end

    # Pack TL string EXACTLY like Telethon
    def self.pack_tl_string(data)
      # Convert to byte string if needed
      byte_data = data.dup.force_encoding('ASCII-8BIT')

      result = if byte_data.length >= 254
                 # Long form: 254 + 3-byte length + data + padding
                 length_bytes = [byte_data.length].pack('L<')[0, 3]  # First 3 bytes of little-endian uint32
                 [254].pack('C') + length_bytes + byte_data
               else
                 # Short form: length + data + padding
                 [byte_data.length].pack('C') + byte_data
               end

      # Padding to 4-byte boundary (EXACTLY like Telethon)
      padding = (4 - (result.length % 4)) % 4
      result += "\x00" * padding
      result
    end
  end
end
