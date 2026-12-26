class Unleak < Formula
  desc "Local secret, PII, and MCP firewall for AI coding agents"
  homepage "https://github.com/Uhudsavasindankacanokcu2/unleak"
  version "1.0.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unleak/releases/download/v#{version}/unleak_#{version}_darwin_arm64.tar.gz"
      sha256 "REPLACE_DARWIN_ARM64_SHA256"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unleak/releases/download/v#{version}/unleak_#{version}_darwin_amd64.tar.gz"
      sha256 "REPLACE_DARWIN_AMD64_SHA256"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unleak/releases/download/v#{version}/unleak_#{version}_linux_arm64.tar.gz"
      sha256 "REPLACE_LINUX_ARM64_SHA256"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unleak/releases/download/v#{version}/unleak_#{version}_linux_amd64.tar.gz"
      sha256 "REPLACE_LINUX_AMD64_SHA256"
    end
  end

  def install
    bin.install "unleak"
  end

  test do
    assert_match "upstream", shell_output("#{bin}/unleak test")
  end
end
