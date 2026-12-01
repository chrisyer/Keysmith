cask "keysmith@alpha" do
  arch arm: "aarch64", intel: "x64"

  version "0.2.0-alpha.10"
  sha256 arm:   "08039779282cf8b9d82c4f1e0fe4be2f2fb7e41ce6a05aadb5de6276d3b9c3b0",
         intel: "ee47aa826fad141312f2fd58fef4a65465440d29ef8939d1bd3d37cfb2896ebc"

  url "https://github.com/chrisyer/Keysmith/releases/download/v#{version}/Keysmith_#{version}_#{arch}.dmg"
  name "Keysmith Alpha"
  desc "Zero-knowledge local vault and Vaultwarden manager (prerelease channel)"
  homepage "https://github.com/chrisyer/Keysmith"

  conflicts_with cask: "chrisyer/keysmith/keysmith"
  depends_on macos: :ventura

  app "Keysmith.app"

  zap trash: [
    "~/Library/Application Support/dev.keysmith.desktop",
    "~/Library/Caches/dev.keysmith.desktop",
    "~/Library/Preferences/dev.keysmith.desktop.plist",
  ]

  caveats <<~EOS
    Keysmith releases are currently ad-hoc signed without Apple Developer notarization.
    If macOS Gatekeeper blocks first launch, approve it in:
      System Settings -> Privacy & Security -> Open Anyway
    Or run manually after verifying the checksum:
      xattr -dr com.apple.quarantine "#{appdir}/Keysmith.app"
  EOS
end
