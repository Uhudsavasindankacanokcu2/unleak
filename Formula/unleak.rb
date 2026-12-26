class Unleak < Formula
  desc "Local secret, PII, and MCP firewall for AI coding agents"
  homepage "https://github.com/Uhudsavasindankacanokcu2/unleak"
  version "1.3.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unleak/releases/download/v#{version}/unleak_#{version}_darwin_arm64.tar.gz"
      sha256 "3f74fc9888b4d46407130f8ce6c80b2a0fa6503539931c23e9b523a5cc250930"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unleak/releases/download/v#{version}/unleak_#{version}_darwin_amd64.tar.gz"
      sha256 "378dc6c1e2bcd0de6bff569870a84145650068775d3f16c1871c9209a288120c"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unleak/releases/download/v#{version}/unleak_#{version}_linux_arm64.tar.gz"
      sha256 "fd7bb0ff513ca0d5c06dea1d3d6b94bc6142ea62cf619cfa3449d37f38094757"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unleak/releases/download/v#{version}/unleak_#{version}_linux_amd64.tar.gz"
      sha256 "bb8920df489961608d6da5849cf5d130bb4eaa5d31e37e64d8e0e9e645a86abc"
    end
  end

  def install
    bin.install "unleak"
  end

  test do
    assert_match "upstream", shell_output("#{bin}/unleak test")
  end
end
