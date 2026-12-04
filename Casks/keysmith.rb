cask "keysmith" do
  arch arm: "aarch64", intel: "x64"

  version "0.2.2"
  sha256 arm:   "1b5efb6061230eac39bd707b3acb79d34cb3d41c3f8879c97709d56c456bb170",
         intel: "6b3cb24ad0a943b3d54a3c105604a7db481d245ca57d652d0dda4d12078788bd"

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
