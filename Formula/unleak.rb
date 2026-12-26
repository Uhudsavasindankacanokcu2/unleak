class Unleak < Formula
  desc "Local secret, PII, and MCP firewall for AI coding agents"
  homepage "https://github.com/Uhudsavasindankacanokcu2/unleak"
  version "1.2.1"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unleak/releases/download/v#{version}/unleak_#{version}_darwin_arm64.tar.gz"
      sha256 "e1d191d989fd3820186c9ff8a735e1f4ac34708c2af86ed7cc16b389e3107643"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unleak/releases/download/v#{version}/unleak_#{version}_darwin_amd64.tar.gz"
      sha256 "b869271df3642d06fa556f4f26e69e0f73db296f5dfad673feaf69012f93dd51"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unleak/releases/download/v#{version}/unleak_#{version}_linux_arm64.tar.gz"
      sha256 "ecafb6179a7f7ef246642a229e651ecfd34bb244c1cb9c8221ab3e3518b9db8d"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unleak/releases/download/v#{version}/unleak_#{version}_linux_amd64.tar.gz"
      sha256 "a8cca30b427b9b893f740c02b176a6f1ca1a523a4f28d631b6b0872770926a8b"
    end
  end

  def install
    bin.install "unleak"
  end

  test do
    assert_match "upstream", shell_output("#{bin}/unleak test")
  end
end
