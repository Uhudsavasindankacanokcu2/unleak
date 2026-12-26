class Unleak < Formula
  desc "Local secret, PII, and MCP firewall for AI coding agents"
  homepage "https://github.com/Uhudsavasindankacanokcu2/unleak"
  version "1.4.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unleak/releases/download/v#{version}/unleak_#{version}_darwin_arm64.tar.gz"
      sha256 "2c9ecfd7a67e2efed8fb4f7f176af5c46f5ce1aa080f7bb47907c87c812882d8"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unleak/releases/download/v#{version}/unleak_#{version}_darwin_amd64.tar.gz"
      sha256 "e8adad734b8ef119c990a8d2cdf346c4b97f52030b64a80a42b48530085bdc51"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unleak/releases/download/v#{version}/unleak_#{version}_linux_arm64.tar.gz"
      sha256 "3ce9fdd02d4e77bf7c56ef689f5168ea5d9f19ec478dac62f9a216e323792862"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unleak/releases/download/v#{version}/unleak_#{version}_linux_amd64.tar.gz"
      sha256 "d9ebd6097779860593583d23f1f6ca2c5b7d3f676fe092a5be92926ad3630862"
    end
  end

  def install
    bin.install "unleak"
  end

  test do
    assert_match "upstream", shell_output("#{bin}/unleak test")
  end
end
