# frozen_string_literal: true

require_relative "lib/telegram_mtproto/version"

Gem::Specification.new do |spec|
  spec.name = "telegram-mtproto-ruby"
  spec.version = TelegramMtproto::VERSION
  spec.authors = ["mikefluff"]
  spec.email = ["mike@mikefluff.com"]

  spec.summary = "Pure Ruby MTProto 2.0 implementation for Telegram API"
  spec.description = "A complete Ruby implementation of Telegram's MTProto 2.0 protocol with DH handshake, AES-IGE encryption, and TL schema support. Includes auth.sendCode, auth.signIn, contacts.getContacts, messages.sendMessage, and updates.getDifference methods."
  spec.homepage = "https://github.com/mikefluff/telegram-mtproto-ruby"
  spec.required_ruby_version = ">= 3.0.0"

  spec.metadata["allowed_push_host"] = "https://rubygems.org"
  spec.metadata["homepage_uri"] = spec.homepage
  spec.metadata["source_code_uri"] = "https://github.com/mikefluff/telegram-mtproto-ruby"

  # Specify which files should be added to the gem when it is released.
  # The `git ls-files -z` loads the files in the RubyGem that have been added into git.
  gemspec = File.basename(__FILE__)
  spec.files = IO.popen(%w[git ls-files -z], chdir: __dir__, err: IO::NULL) do |ls|
    ls.readlines("\x0", chomp: true).reject do |f|
      (f == gemspec) ||
        f.start_with?(*%w[bin/ Gemfile .gitignore .rspec spec/ .github/])
    end
  end
  spec.bindir = "exe"
  spec.executables = spec.files.grep(%r{\Aexe/}) { |f| File.basename(f) }
  spec.require_paths = ["lib"]

  # Uncomment to register a new dependency of your gem
  # spec.add_dependency "example-gem", "~> 1.0"

  # For more information and examples about making a new gem, check out our
  # guide at: https://bundler.io/guides/creating_gem.html
end
