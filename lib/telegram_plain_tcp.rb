require 'socket'
require 'timeout'
require 'openssl'

class TelegramPlainTcp
  def initialize(host, port)
    @host = host
    @port = port
    @socket = nil
  end

  def connect
    return if @socket
    
    Rails.logger.info "🔌 PLAIN TCP: connecting to #{@host}:#{@port}..."
    @socket = TCPSocket.new(@host, @port)
    Rails.logger.info "✅ PLAIN TCP: connected to #{@host}:#{@port}"
  end

  def send(data)
    connect unless @socket
    
    Rails.logger.info "📤 PLAIN TCP: sending #{data.length} bytes"
    Rails.logger.info "📡 PLAIN TCP SEND (#{data.length} bytes): #{data.unpack1('H*')}"
    
    written = @socket.write(data)
    Rails.logger.info "📤 PLAIN TCP: wrote #{written} bytes to socket"
  end

  def recv(timeout: 60)
    connect unless @socket
    
    Rails.logger.info "📥 PLAIN TCP: waiting for response (#{timeout}s timeout)..."
    
    begin
      Timeout::timeout(timeout) do
        # Read first 8 bytes for MTProto header
        header = read_exactly(8)
        Rails.logger.info "📥 PLAIN TCP: got header: #{header.unpack1('H*')}"
        
        # auth_key_id (8 bytes) + msg_id (8 bytes) already read
        # Now read length (4 bytes)
        length_bytes = read_exactly(4)
        length = length_bytes.unpack1('L<')
        Rails.logger.info "📥 PLAIN TCP: message length: #{length} bytes"
        
        # Read the actual message body
        body = read_exactly(length)
        Rails.logger.info "📥 PLAIN TCP: got body: #{length} bytes"
        
        # Combine all parts
        result = header + length_bytes + body
        Rails.logger.info "📡 PLAIN TCP RECV (#{result.length} bytes): #{result.unpack1('H*')}"
        
        result
      end
    rescue Timeout::Error
      Rails.logger.error "❌ PLAIN TCP: timeout waiting for response"
      raise "PLAIN TCP timeout"
    rescue => e
      Rails.logger.error "❌ PLAIN TCP: recv error: #{e.message}"
      raise "PLAIN TCP recv error: #{e.message}"
    end
  end

  def close
    if @socket
      Rails.logger.debug "🔌 Closing plain TCP connection"
      begin
        @socket.close
      rescue => e
        Rails.logger.debug "❌ Error closing plain TCP: #{e.message}"
      end
      @socket = nil
    end
  end

  private

  def read_exactly(bytes_needed)
    result = ''.b
    while result.length < bytes_needed
      chunk = @socket.read(bytes_needed - result.length)
      if chunk.nil? || chunk.empty?
        raise "EOF while reading: expected #{bytes_needed}, got #{result.length}"
      end
      result += chunk
      Rails.logger.debug "📥 PLAIN TCP: read #{chunk.length} bytes (#{result.length}/#{bytes_needed})"
    end
    result
  end
end
