import SwiftUI
#if canImport(UIKit)
import UIKit
#endif

public struct RootContentView: View {
    public let store: KeysmithStore
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass

    private var isPadIdiom: Bool {
        #if canImport(UIKit)
        return UIDevice.current.userInterfaceIdiom == .pad
        #else
        return false
        #endif
    }

    public init(store: KeysmithStore) {
        self.store = store
    }

    public var body: some View {
        ZStack {
            Group {
                if !store.isInitialized && store.isLoading {
                    VStack(spacing: 14) {
                        ProgressView()
                        Text("Keysmith")
                            .font(.headline)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(Color(.systemGroupedBackground))
                } else {
                    switch store.session.status {
                    case .unauthenticated:
                        AuthView(store: store)
                    case .locked:
                        LockScreenView(store: store)
                    case .unlocked:
                        if isPadIdiom && horizontalSizeClass == .regular {
                            iPadWorkspaceView(store: store)
                        } else {
                            iPhoneMainTabView(store: store)
                        }
                    }
                }
            }

            if let toast = store.toastMessage {
                VStack {
                    let toastLabel = Text(toast)
                        .font(.caption.weight(.semibold))
                        .lineLimit(2)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 8)

                    Group {
                        if store.session.vibrancyEnabled {
                            toastLabel
                                .glassEffect(.regular, in: .capsule)
                        } else {
                            toastLabel
                                .background(Color(.secondarySystemGroupedBackground), in: Capsule())
                                .overlay(Capsule().strokeBorder(Color.primary.opacity(0.08), lineWidth: 1))
                        }
                    }
                    .padding(.horizontal, 16)
                    .padding(.top, 60)
                    Spacer()
                }
                .transition(.move(edge: .top).combined(with: .opacity))
                .allowsHitTesting(false)
            }

            PrivacyShieldOverlay(
                isAppSwitcherBlurVisible: store.isPrivacyShieldVisible,
                isScreenCapturedWarningVisible: store.isScreenCaptured && store.session.screenCaptureProtected && store.session.status == .unlocked,
                l10n: store.l10n,
                vibrancyEnabled: store.session.vibrancyEnabled
            )
        }
        .animation(.easeInOut(duration: 0.18), value: store.toastMessage)
        .animation(.easeInOut(duration: 0.16), value: store.isPrivacyShieldVisible)
    }
}
