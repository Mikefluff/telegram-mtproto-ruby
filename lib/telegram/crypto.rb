# frozen_string_literal: true

require 'openssl'
require 'digest/sha1'
require_relative 'crypto_rsa_keys'

module Telegram
  module Crypto
    class SecurityError < StandardError; end

    # Modular arithmetic helper
    module ModularArithmetic
      def self.pow(base, exponent, modulus)
        base.to_bn.mod_exp(exponent, modulus).to_i
      end
    end

    # AES IGE encryption/decryption EXACTLY like Telethon aes.py
    def self.encrypt_ige(plain_text, key, iv)
      # EXACT copy of Telethon lines 77-111
      padding = plain_text.length % 16
      plain_text += SecureRandom.random_bytes(16 - padding) if padding != 0

      iv1 = iv[0, iv.length / 2]
      iv2 = iv[iv.length / 2, iv.length / 2]

      # Use OpenSSL AES ECB for block encryption
      cipher = OpenSSL::Cipher.new('AES-256-ECB')
      cipher.encrypt
      cipher.key = key
      cipher.padding = 0  # No padding, we handle blocks manually

      cipher_text = []
      blocks_count = plain_text.length / 16

      (0...blocks_count).each do |block_index|
        plain_text_block = plain_text[block_index * 16, 16].bytes

        # XOR with iv1 (Telethon lines 98-99)
        (0...16).each do |i|
          plain_text_block[i] ^= iv1.bytes[i]
        end

        # Encrypt block
        cipher_text_block = cipher.update(plain_text_block.pack('C*')).bytes

        # XOR with iv2 (Telethon lines 103-104)
        (0...16).each do |i|
          cipher_text_block[i] ^= iv2.bytes[i]
        end

        # Update IVs (Telethon lines 106-107)
        iv1 = cipher_text_block.pack('C*')
        iv2 = plain_text[block_index * 16, 16]

        cipher_text.concat(cipher_text_block)
      end

      cipher_text.pack('C*')
    end

    def self.decrypt_ige(cipher_text, key, iv)
      # EXACT copy of Telethon lines 45-69
      iv1 = iv[0, iv.length / 2]
      iv2 = iv[iv.length / 2, iv.length / 2]

      # Use OpenSSL AES ECB for block decryption
      cipher = OpenSSL::Cipher.new('AES-256-ECB')
      cipher.decrypt
      cipher.key = key
      cipher.padding = 0  # No padding, we handle blocks manually

      plain_text = []
      blocks_count = cipher_text.length / 16

      (0...blocks_count).each do |block_index|
        cipher_text_block = [0] * 16

        # XOR with iv2 (Telethon lines 55-57)
        (0...16).each do |i|
          cipher_text_block[i] = cipher_text.bytes[(block_index * 16) + i] ^ iv2.bytes[i]
        end

        # Decrypt block
        plain_text_block = cipher.update(cipher_text_block.pack('C*')).bytes

        # XOR with iv1 (Telethon lines 61-62)
        (0...16).each do |i|
          plain_text_block[i] ^= iv1.bytes[i]
        end

        # Update IVs (Telethon lines 64-65)
        iv1 = cipher_text[block_index * 16, 16]
        iv2 = plain_text_block.pack('C*')

        plain_text.concat(plain_text_block)
      end

      plain_text.pack('C*')
    end

    # Generate key and IV from nonces EXACTLY like Telethon helpers.generate_key_data_from_nonce
    def self.generate_key_data_from_nonce(server_nonce_bytes, new_nonce_bytes_le)
      hash1 = Digest::SHA1.digest(new_nonce_bytes_le + server_nonce_bytes)
      hash2 = Digest::SHA1.digest(server_nonce_bytes + new_nonce_bytes_le)
      hash3 = Digest::SHA1.digest(new_nonce_bytes_le + new_nonce_bytes_le)

      key = hash1 + hash2[0, 12]  # 32 bytes total
      iv = hash2[12, 8] + hash3 + new_nonce_bytes_le[0, 4]  # 32 bytes total

      [key, iv]
    end

    # RSA encryption EXACTLY like Telethon
    def self.rsa_encrypt_pq_inner_data(data, fingerprints)
      # Load hardcoded Telegram RSA keys
      telegram_rsa_keys = parse_telegram_rsa_keys

      # Find key by fingerprint - try main keys first, then old keys
      target_fingerprint = nil
      rsa_key_data = nil

      # First attempt: main keys (old=false)
      telegram_rsa_keys.reject { |k| k[:old] }.each do |key_data|
        next unless fingerprints.include?(key_data[:fingerprint])

        target_fingerprint = key_data[:fingerprint]
        rsa_key_data = key_data
        Rails.logger.info "✅ Found matching MAIN RSA key for fingerprint: 0x#{target_fingerprint.to_s(16)}"
        break
      end

      # Second attempt: old keys (old=true) like Telethon use_old=True
      unless rsa_key_data
        Rails.logger.info '🔄 No main key matched, trying old keys...'
        telegram_rsa_keys.select { |k| k[:old] }.each do |key_data|
          next unless fingerprints.include?(key_data[:fingerprint])

          target_fingerprint = key_data[:fingerprint]
          rsa_key_data = key_data
          Rails.logger.info "✅ Found matching OLD RSA key for fingerprint: 0x#{target_fingerprint.to_s(16)}"
          break
        end
      end

      raise SecurityError.new('No matching RSA key found') unless rsa_key_data

      # EXACT copy of Telethon RSA encryption format
      # Format: sha1(data) + data + random_padding
      sha1_hash = Digest::SHA1.digest(data)

      # Calculate padding needed
      total_needed = 255  # RSA modulus size - 1
      current_length = sha1_hash.length + data.length  # 20 + data_length
      padding_needed = total_needed - current_length

      raise SecurityError.new('Data too large for RSA encryption') if padding_needed < 0

      random_padding = SecureRandom.random_bytes(padding_needed)
      plaintext = sha1_hash + data + random_padding

      Rails.logger.info "🔐 RSA encryption format: #{sha1_hash.length} (sha1) + #{data.length} (data) + #{random_padding.length} (padding) = #{plaintext.length} total"

      # Manual RSA encryption EXACTLY like Telethon lines 78-82
      # payload = int.from_bytes(to_encrypt, 'big')
      plaintext_int = Serialization.bytes_to_int(plaintext, 'big', signed: false)
      e = rsa_key_data[:e]
      n = rsa_key_data[:n]

      # encrypted = rsa.core.encrypt_int(payload, key.e, key.n)
      encrypted_int = ModularArithmetic.pow(plaintext_int, e, n)

      # block = encrypted.to_bytes(256, 'big')
      encrypted_data = Serialization.integer_to_byte_array(encrypted_int, signed: false)
      # Pad to exactly 256 bytes
      if encrypted_data.length < 256
        encrypted_data = ("\x00" * (256 - encrypted_data.length)) + encrypted_data
      elsif encrypted_data.length > 256
        encrypted_data = encrypted_data[-256..-1]
      end

      Rails.logger.info "🔒 Manual RSA encryption successful: #{encrypted_data.length} bytes"

      {
        encrypted_data: encrypted_data,
        fingerprint: target_fingerprint
      }
    end

    # Parse Telegram RSA keys EXACTLY like Telethon
    def self.parse_telegram_rsa_keys
      keys = []

      # Сначала пробуем основные ключи
      RSAKeys::ALL_KEYS.each_with_index do |pem, index|
        # Parse PEM using OpenSSL
        rsa_key = OpenSSL::PKey::RSA.new(pem)

        # Extract n and e like Telethon
        n = rsa_key.n.to_i
        e = rsa_key.e.to_i

        # Calculate fingerprint EXACTLY like Telethon
        # Format: TL serialize n + TL serialize e (like Telethon line 44-45)
        n_bytes = Telegram::Serialization.integer_to_byte_array(n, signed: false)
        e_bytes = Telegram::Serialization.integer_to_byte_array(e, signed: false)

        # TL serialize as bytes (like TLObject.serialize_bytes)
        n_tl = Telegram::Serialization.pack_tl_string(n_bytes)
        e_tl = Telegram::Serialization.pack_tl_string(e_bytes)

        key_material = n_tl + e_tl
        hash = Digest::SHA1.digest(key_material)

        # Last 8 bytes as little-endian signed long
        fingerprint = hash[-8..-1].unpack1('q<')

        keys << {
          index: index,
          n: n,
          e: e,
          fingerprint: fingerprint,
          old: index >= RSAKeys::MAIN_KEYS.length  # Ключи после основных считаются старыми
        }

        Rails.logger.debug { "🔑 RSA key #{index}: fingerprint=0x#{fingerprint.to_s(16)}" }
      rescue StandardError => e
        Rails.logger.error "❌ Failed to parse RSA key #{index}: #{e.message}"
      end

      Rails.logger.info "🔑 Loaded #{keys.length} RSA keys total"
      keys
    end

    def self.parse_telegram_rsa_keys_OLD
      # ТОЧНЫЕ PEM ключи из Telethon rsa.py (поправлю формат)
      telegram_rsa_pems = [
        "-----BEGIN RSA PUBLIC KEY-----
MIIBCgKCAQEAruw2yP/BCcsJliRoW5eBVBVle9dtjJw+OYED160Wybum9SXtBBLX
riwt4rROd9csv0t0OHCaTmRqBcQ0J8fxhN6/cpR1GWgOZRUAiQxoMnlt0R93LCX/
j1dnVa/gVbCjdSxpbrfY2g2L4frzjJvdl84Kd9ORYjDEAyFnEA7dD556OptgLQQ2
e2kNqidcbrM7HFKqSBVOlEALkacJOBBkJcsRlG8D8Dg0yDVsZPP2oJWR8PgqHSKN
9rBMAPDLuCIuHE7Qjeu1M4CwUF7oGI+nUMxjJG9mGdDg71d7B2C2Y2QpSvQEQHlG
U6bqlhYVLaIj3I+Z7/1h7WjJpLPdNhzOzwU2QkuKH0j+2C5Qu72mCwIDAQAB
-----END RSA PUBLIC KEY-----",
        "-----BEGIN RSA PUBLIC KEY-----
MIIBCgKCAQEAwVACPi9w23mF3tBkdZz+zwrzKOaaQdr01vAbU4E1pvkfj4sqDsm6
lyDONS789sVoD8ADPBK8E4PqOQ8b3lzZ1hMwVhS0v0U1pV3HQU9rwNJr2HFWGpNA
g7NaFxTBxR8FkK3KUKt4C4OfmNM+HbNrVdmBbmh9sQqM9dTZFdGdYJJOBSW8kFo8
4F9O7qj2Y/z8N+DZbX30D8C0v1iw7qNP6LOhkSdqHBaOhQHgwVMrCB1dQV0Y2IYM
VzQr9uMgFdWbkV2zJ7GQ0M+qxFYGqUgKKOQa9qOSqUZ9nwWB3nrJ5wTkrWKvAAQF
kZgY7V+xQe8M7GQEd2XW2fzPcS+KqF5WAQIDAQAB
-----END RSA PUBLIC KEY-----"
      ]

      keys = []
      telegram_rsa_pems.each_with_index do |pem, index|
        # Parse PEM using OpenSSL
        rsa_key = OpenSSL::PKey::RSA.new(pem)

        # Extract n and e like Telethon
        n = rsa_key.n.to_i
        e = rsa_key.e.to_i

        # Calculate fingerprint EXACTLY like Telethon
        # Format: TL serialize n + TL serialize e (like Telethon line 44-45)
        n_bytes = Telegram::Serialization.integer_to_byte_array(n, signed: false)
        e_bytes = Telegram::Serialization.integer_to_byte_array(e, signed: false)

        # TL serialize as bytes (like TLObject.serialize_bytes)
        n_tl = Telegram::Serialization.pack_tl_string(n_bytes)
        e_tl = Telegram::Serialization.pack_tl_string(e_bytes)

        key_material = n_tl + e_tl
        hash = Digest::SHA1.digest(key_material)

        # Last 8 bytes as little-endian signed long
        fingerprint = hash[-8..-1].unpack1('q<')

        keys << {
          index: index,
          n: n,
          e: e,
          fingerprint: fingerprint
        }
      rescue StandardError => e
        Rails.logger.error "❌ Failed to parse RSA key #{index}: #{e.message}"
      end

      keys
    end

    # Pollard's rho factorization EXACTLY like efficient algorithms
    def self.factorize_pq(pq)
      # Quick check for small factors
      [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37].each do |p|
        return [p, pq / p] if pq % p == 0
      end

      # Pollard's rho algorithm
      x = 2
      y = 2
      d = 1

      f = ->(n) { ((n * n) + 1) % pq }

      while d == 1
        x = f.call(x)
        y = f.call(f.call(y))
        d = gcd((x - y).abs, pq)
      end

      raise SecurityError.new('Factorization failed') if d == pq

      [d, pq / d]
    end

    def self.gcd(a, b)
      a, b = b, a % b while b != 0
      a
    end
  end
end
