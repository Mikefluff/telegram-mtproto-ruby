# frozen_string_literal: true

require_relative "telegram_mtproto/version"
require_relative "telegram_m_t_proto_clean"

module TelegramMtproto
  class Error < StandardError; end
  
  # Main MTProto client class
  # 
  # Example usage:
  #   client = TelegramMtproto.new(api_id, api_hash, phone_number)
  #   result = client.send_code
  #   if result[:success]
  #     auth_result = client.sign_in(result[:phone_code_hash], pin_code)
  #   end
  def self.new(api_id, api_hash, phone_number)
    TelegramMTProtoClean.new(api_id, api_hash, phone_number)
  end
end
