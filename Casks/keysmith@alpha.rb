cask "keysmith@alpha" do
  arch arm: "aarch64", intel: "x64"

  version "0.2.0-alpha.8"
  sha256 arm:   "662d34e57d73b22f9ebbc1ac986d7ae5142a5160c93d8999d0e4a216311d6d38",
         intel: "28e8d2dbc855e103439cbfc35db0ada356806f587318ce97622981ddd7296d57"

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
