cask "keysmith@alpha" do
  arch arm: "aarch64", intel: "x64"

  version "0.2.0-alpha.2"
  sha256 arm:   "8500d62a893586f3e5b51a11e5e10354d1c2c849a82e55ed53b20110ba7267d9",
         intel: "51ab7730959b1c0c12badfa2838008ef2dd62ff8d5ebc940a2017c7c6abc82d9"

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
