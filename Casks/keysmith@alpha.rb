cask "keysmith@alpha" do
  arch arm: "aarch64", intel: "x64"

  version "0.2.0-rc.1"
  sha256 arm:   "c9c2ecef78654516608278f71c2826d01d23e87393bafb6d302b11971c9ec9cc",
         intel: "451caff7f0b0af6b023217dee78e79d819a70180bb876ff6eb89a570e347e8f7"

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
