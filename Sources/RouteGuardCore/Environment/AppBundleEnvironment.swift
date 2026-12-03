import Foundation

/// Describes the runtime bundle location of RouteGuard so DMG-mounted or App-Translocated
/// launches can be detected early and handled gracefully without breaking helper paths or login items.
public struct AppBundleEnvironment: Equatable, Sendable {
    public let bundlePath: String

    public init(bundlePath: String) {
        self.bundlePath = ManagedApp.normalizePath(bundlePath)
    }

    public static var current: AppBundleEnvironment {
        AppBundleEnvironment(bundlePath: Bundle.main.bundleURL.standardizedFileURL.path)
    }

    public var isAppBundle: Bool {
        bundlePath.hasSuffix(".app")
    }

    public var isRunningFromDiskImage: Bool {
        bundlePath.hasPrefix("/Volumes/")
    }

    public var isAppTranslocated: Bool {
        bundlePath.contains("/AppTranslocation/")
    }

    public var isInApplicationsFolder: Bool {
        if bundlePath.hasPrefix("/Applications/") {
            return true
        }
        let userApps = ManagedApp.normalizePath(
            FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent("Applications", isDirectory: true).path
        )
        return bundlePath.hasPrefix(userApps + "/")
    }

    /// True when the bundle sits in a path that will not survive a restart: a DMG mount or an App
    /// Translocation temporary directory. Only features that record the bundle's own path need this
    /// (launch at login); the built-in Guardian helper is installed elsewhere and does not.
    public var requiresRelocationToApplications: Bool {
        isAppBundle && (isRunningFromDiskImage || isAppTranslocated)
    }
}
