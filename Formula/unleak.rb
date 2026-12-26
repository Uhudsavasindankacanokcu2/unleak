class Unleak < Formula
  desc "Local secret, PII, and MCP firewall for AI coding agents"
  homepage "https://github.com/Uhudsavasindankacanokcu2/unleak"
  version "1.1.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unleak/releases/download/v#{version}/unleak_#{version}_darwin_arm64.tar.gz"
      sha256 "f7aebcc72b00d0f53810300daa7e4c531ca45be14e15f7a39a79a7c724ac94e7"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unleak/releases/download/v#{version}/unleak_#{version}_darwin_amd64.tar.gz"
      sha256 "7739bde63ed88fddd1a786b1d6098b2e421836bfa78d2872127f5588aaa7ab06"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unleak/releases/download/v#{version}/unleak_#{version}_linux_arm64.tar.gz"
      sha256 "c4f7a9a5e9d959d784c30fdbd1efd01f19e355423b1c7b6c1705fdc88d119c2e"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unleak/releases/download/v#{version}/unleak_#{version}_linux_amd64.tar.gz"
      sha256 "550a66a37af6c05409f209c2b52a2ff17904f162a9cbe1889c3bf358c387bb2c"
    end
  end

  def install
    bin.install "unleak"
  end

  test do
    assert_match "upstream", shell_output("#{bin}/unleak test")
  end
end
