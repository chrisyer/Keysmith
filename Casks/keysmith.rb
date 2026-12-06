cask "keysmith" do
  arch arm: "aarch64", intel: "x64"

  version "0.2.5"
  sha256 arm:   "64ab5dd941c0814a8869066778ae03a54edd52e1ba134e0bc1f9714431404fe6",
         intel: "e609d3cd905a965af8f4e5391c4296552b3e88c1cbc36990a5338885fecab37f"

  url "https://github.com/chrisyer/Keysmith/releases/download/v#{version}/Keysmith_#{version}_#{arch}.dmg"
  name "Keysmith"
  desc "Zero-knowledge local encrypted vault and Vaultwarden password manager"
  homepage "https://github.com/chrisyer/Keysmith"

  conflicts_with cask: "chrisyer/keysmith/keysmith@alpha"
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
