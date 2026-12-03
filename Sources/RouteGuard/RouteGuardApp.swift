import AppKit
import RouteGuardCore
import SwiftUI

@MainActor
final class RouteGuardAppDelegate: NSObject, NSApplicationDelegate {
    let coordinator = AppCoordinator()

    func applicationDidFinishLaunching(_ notification: Notification) {
        Task { @MainActor in
            await coordinator.startIfNeeded()
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        coordinator.stopForTermination()
    }
}

@main
struct RouteGuardApp: App {
    @NSApplicationDelegateAdaptor(RouteGuardAppDelegate.self) private var appDelegate

    private var coordinator: AppCoordinator {
        appDelegate.coordinator
    }

    var body: some Scene {
        MenuBarExtra {
            MenuBarView(coordinator: coordinator)
                .task {
                    await coordinator.startIfNeeded()
                }
        } label: {
            Label {
                Text("RouteGuard")
            } icon: {
                Image(systemName: menuBarSymbolName)
                    .symbolRenderingMode(.palette)
                    .foregroundStyle(menuBarSymbolColor, .primary)
            }
        }
        .menuBarExtraStyle(.window)

        Window("RouteGuard 线路卫士", id: "dashboard") {
            MainWindowView(coordinator: coordinator)
                .frame(minWidth: 980, minHeight: 640)
                .task {
                    await coordinator.startIfNeeded()
                }
        }
        .defaultSize(width: 1120, height: 740)

        Window("首次配置向导", id: "onboarding") {
            OnboardingWizardView(coordinator: coordinator)
                .frame(width: 680, height: 540)
                .task {
                    await coordinator.startIfNeeded()
                }
        }
        .windowResizability(.contentSize)
    }

    private var menuBarSymbolName: String {
        if !coordinator.settings.masterEnabled {
            return "shield.slash"
        }
        if coordinator.isProtectionLost && coordinator.isGuardianProtectingOfflineApps {
            return "lock.shield.fill"
        }
        switch coordinator.health.level {
        case .healthy:
            return "shield.checkered"
        case .warning:
            return "exclamationmark.shield.fill"
        case .critical:
            return "xmark.shield.fill"
        }
    }

    private var menuBarSymbolColor: Color {
        if !coordinator.settings.masterEnabled {
            return .secondary
        }
        if coordinator.isProtectionLost {
            return coordinator.isGuardianProtectingOfflineApps ? .purple : .red
        }
        if !coordinator.settings.lineEnabled || coordinator.isLineDownBlocked {
            return .purple
        }
        switch coordinator.health.level {
        case .healthy: return .green
        case .warning: return .yellow
        case .critical: return .red
        }
    }
}
