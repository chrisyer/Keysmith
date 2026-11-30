cask "keysmith@alpha" do
  arch arm: "aarch64", intel: "x64"

  version "0.2.0-alpha.4"
  sha256 arm:   "fad454302e710ac09b59482da7c621e8cf0a7464623220fce8fe74fdbeb00a01",
         intel: "cf3c8c98ceffb88607e2cba97b70e7134f731412aece9445f22599c4108b06e9"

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
