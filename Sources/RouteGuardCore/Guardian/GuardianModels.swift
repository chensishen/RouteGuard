import Foundation

public enum GuardianConstants {
    /// Root-owned runtime directory (0700) created by the embedded Guardian helper.
    public static let runtimeDir = "/var/run/routeguard-guardian"
    public static let configFilePath = "/var/run/routeguard-guardian/guard-config.json"
    public static let rulesFilePath = "/var/run/routeguard-guardian/guard-managed-apps.yaml"
    public static let mihomoActiveConfigPath = "/var/run/routeguard-guardian/guard-mihomo-active.yaml"
    public static let mihomoIdleConfigPath = "/var/run/routeguard-guardian/guard-mihomo-idle.yaml"
    public static let socketPath = "/var/run/routeguard-daemon.sock"
    public static let logFilePath = "/Library/Logs/RouteGuardDaemon.log"

    /// TCC-safe root-owned directory holding the setuid embedded helper binaries (NO LaunchDaemon, strictly spawned & stopped by RouteGuard.app).
    public static let embeddedHelperDir = "/Library/Application Support/RouteGuard/embedded"
    public static let embeddedDaemonPath = "/Library/Application Support/RouteGuard/embedded/RouteGuardDaemon"
    public static let embeddedMihomoPath = "/Library/Application Support/RouteGuard/embedded/mihomo"

    // Legacy LaunchDaemon paths (automatically cleaned up on one-time authorization)
    public static let legacyInstallDir = "/Library/Application Support/RouteGuard"
    public static let legacyLaunchDaemonLabel = "com.routeguard.daemon"
    public static let legacyLaunchDaemonPlistPath = "/Library/LaunchDaemons/com.routeguard.daemon.plist"

    /// Dedicated IPv4/IPv6 TUN addresses outside Clash's default 198.18.0.0/15 and fdfe:dcba:9876::/126.
    public static let guardianIPv4 = "198.20.0.1"
    public static let guardianIPv4CIDR = "198.20.0.1/30"
    public static let guardianFakeIPRangeForTUN = "198.20.0.1/16"
    public static let guardianIPv6 = "fdfe:dcba:9877::1"
    public static let guardianIPv6CIDR = "fdfe:dcba:9877::1/126"
    public static let guardianControllerHostPort = "127.0.0.1:19099"
    public static let guardianControllerURL = "http://127.0.0.1:19099"

    public static let guardianTUNIPs: Set<String> = [guardianIPv4, guardianIPv6]
}

/// Non-colliding split route table for the Guardian TUN.
///
/// FlClash / Mihomo `auto-route: true` installs 8 IPv4 routes:
/// `1/8, 2/7, 4/6, 8/5, 16/4, 32/3, 64/2, 128/1` (and IPv6 `::/1, 8000::/1`).
///
/// Every override route here is strictly 1 bit longer than FlClash's routes:
/// - Zero `EEXIST` collision when FlClash starts TUN while Guardian is blocking.
/// - Strictly higher priority (longest-prefix-match) while Guardian is engaged,
///   so even a misconfigured/Direct-mode FlClash cannot leak managed-app traffic.
/// - Preserves `default -> en0` (so `auto-detect-interface: true` stays loop-free),
///   `0.0.0.0/8` (DHCP), `127.0.0.0/8` (`lo0`), directly-connected LAN `/24`,
///   `169.254.0.0/16` (link-local), and `224.0.0.0/4` (multicast).
public enum GuardianRouteTable {
    /// Applied first on VPN teardown (~3ms) to immediately close 128.0.0.0–255.255.255.255,
    /// while `0.0.0.0/1` underlay already covers 1.0.0.0–127.255.255.255 with 0ms gap.
    public static let ipv4FastCoverRoutes: [String] = [
        "128.0.0.0/2",
        "192.0.0.0/2"
    ]

    public static let ipv4LowerSplitRoutes: [String] = [
        "1.0.0.0/9",
        "1.128.0.0/9",
        "2.0.0.0/8",
        "3.0.0.0/8",
        "4.0.0.0/7",
        "6.0.0.0/7",
        "8.0.0.0/6",
        "12.0.0.0/6",
        "16.0.0.0/5",
        "24.0.0.0/5",
        "32.0.0.0/4",
        "48.0.0.0/4",
        "64.0.0.0/3",
        "96.0.0.0/3"
    ]

    public static let ipv4OverrideRoutes: [String] = ipv4FastCoverRoutes + ipv4LowerSplitRoutes

    /// Kept installed underneath FlClash's `1/8..64/2` while yielded so `1.0.0.0–127.255.255.255`
    /// falls back to Guardian at 0ms when FlClash deletes its routes.
    public static let ipv4UnderlayRoutes: [String] = [
        "0.0.0.0/1"
    ]

    /// Strictly more specific than FlClash's `::/1` and `8000::/1`,
    /// while preserving `::1/128` (`lo0`) and `fe80::/10` (link-local).
    public static let ipv6OverrideRoutes: [String] = [
        "::/2",
        "4000::/2",
        "8000::/2",
        "c000::/2"
    ]
}

public struct GuardianAppEntry: Codable, Equatable, Hashable, Sendable {
    public var id: String
    public var name: String
    public var bundleID: String
    public var bundlePath: String
    public var extraPaths: [String]
    public var enabled: Bool

    public init(
        id: String,
        name: String,
        bundleID: String,
        bundlePath: String,
        extraPaths: [String] = [],
        enabled: Bool = true
    ) {
        self.id = id
        self.name = name
        self.bundleID = bundleID
        self.bundlePath = ManagedApp.normalizePath(bundlePath)
        self.extraPaths = extraPaths.map(ManagedApp.normalizePath).filter { !$0.isEmpty }
        self.enabled = enabled
    }

    public init(from app: ManagedApp) {
        self.init(
            id: app.id,
            name: app.name,
            bundleID: app.bundleID,
            bundlePath: app.bundlePath,
            extraPaths: app.extraPaths,
            enabled: app.enabled
        )
    }

    public func toManagedApp() -> ManagedApp {
        ManagedApp(
            id: id,
            name: name,
            bundleID: bundleID,
            bundlePath: bundlePath,
            extraPaths: extraPaths,
            enabled: enabled
        )
    }
}

public struct GuardianConfig: Codable, Equatable, Sendable {
    public var masterEnabled: Bool
    public var lineEnabled: Bool
    public var allowLAN: Bool
    public var clashAPIURL: String
    public var clashSecret: String
    public var wgOutboundName: String
    public var ruleProviderName: String
    public var blockRuleProviderName: String
    public var managedApps: [GuardianAppEntry]

    public init(
        masterEnabled: Bool = true,
        lineEnabled: Bool = true,
        allowLAN: Bool = false,
        clashAPIURL: String = "http://127.0.0.1:9090",
        clashSecret: String = "",
        wgOutboundName: String = "",
        ruleProviderName: String = "managed-apps",
        blockRuleProviderName: String = "managed-apps-block",
        managedApps: [GuardianAppEntry] = []
    ) {
        self.masterEnabled = masterEnabled
        self.lineEnabled = lineEnabled
        self.allowLAN = allowLAN
        self.clashAPIURL = clashAPIURL
        self.clashSecret = clashSecret
        self.wgOutboundName = wgOutboundName
        self.ruleProviderName = ruleProviderName
        self.blockRuleProviderName = blockRuleProviderName
        self.managedApps = managedApps
    }

    public init(settings: AppSettings, secret: String, apps: [ManagedApp]) {
        self.init(
            masterEnabled: settings.masterEnabled,
            lineEnabled: settings.lineEnabled,
            allowLAN: settings.allowLAN,
            clashAPIURL: settings.clashAPIURL,
            clashSecret: secret,
            wgOutboundName: settings.wgOutboundName,
            ruleProviderName: settings.ruleProviderName,
            blockRuleProviderName: settings.blockRuleProviderName,
            managedApps: apps.map(GuardianAppEntry.init(from:))
        )
    }

    public var enabledApps: [GuardianAppEntry] {
        managedApps.filter(\.enabled)
    }

    /// Validates untrusted inputs at daemon IPC boundary.
    public func sanitized() -> GuardianConfig {
        let safeURL: String
        if (try? ClashAPIClient.validateLoopbackURL(clashAPIURL)) != nil {
            safeURL = clashAPIURL.trimmingCharacters(in: .whitespacesAndNewlines)
        } else {
            safeURL = "http://127.0.0.1:9090"
        }

        let safeApps: [GuardianAppEntry] = managedApps.compactMap { entry in
            guard Self.isSafeAbsolutePath(entry.bundlePath) else { return nil }
            let cleanExtras = entry.extraPaths.filter(Self.isSafeAbsolutePath)
            return GuardianAppEntry(
                id: entry.id,
                name: entry.name.replacingOccurrences(of: "\n", with: " ").replacingOccurrences(of: "\r", with: " "),
                bundleID: entry.bundleID.replacingOccurrences(of: "\n", with: "").replacingOccurrences(of: "\r", with: ""),
                bundlePath: entry.bundlePath,
                extraPaths: cleanExtras,
                enabled: entry.enabled
            )
        }

        return GuardianConfig(
            masterEnabled: masterEnabled,
            lineEnabled: lineEnabled,
            allowLAN: allowLAN,
            clashAPIURL: safeURL,
            clashSecret: clashSecret.trimmingCharacters(in: .newlines),
            wgOutboundName: wgOutboundName.trimmingCharacters(in: .whitespacesAndNewlines),
            ruleProviderName: ruleProviderName.trimmingCharacters(in: .whitespacesAndNewlines),
            blockRuleProviderName: blockRuleProviderName.trimmingCharacters(in: .whitespacesAndNewlines),
            managedApps: safeApps
        )
    }

    public static func isSafeAbsolutePath(_ path: String) -> Bool {
        let normalized = ManagedApp.normalizePath(path)
        guard normalized.hasPrefix("/") else { return false }
        guard !normalized.contains("\n"), !normalized.contains("\r"), !normalized.contains("\0") else {
            return false
        }
        return !ProcessController.isProtectedSystemOrClashPath(normalized)
    }
}

public enum GuardianMode: String, Codable, Equatable, Sendable {
    case blocking
    case yieldedToVPN = "yielded_to_vpn"
    case paused
    case starting
    case error

    public var displayName: String {
        switch self {
        case .blocking: return "守护断网保护中"
        case .yieldedToVPN: return "已交由 VPN 专属线路"
        case .paused: return "已暂停"
        case .starting: return "守护启动中"
        case .error: return "守护异常"
        }
    }
}

public struct GuardianStatus: Codable, Equatable, Sendable {
    public var mode: GuardianMode
    public var daemonPID: Int32
    public var mihomoPID: Int32?
    public var mihomoRunning: Bool
    public var guardianTUNInterface: String?
    public var routesEngaged: Bool
    public var vpnTUNActive: Bool
    public var vpnRulesHealthy: Bool
    public var managedAppCount: Int
    public var reason: String
    public var updatedAt: Date

    public init(
        mode: GuardianMode,
        daemonPID: Int32,
        mihomoPID: Int32?,
        mihomoRunning: Bool,
        guardianTUNInterface: String?,
        routesEngaged: Bool,
        vpnTUNActive: Bool,
        vpnRulesHealthy: Bool,
        managedAppCount: Int,
        reason: String,
        updatedAt: Date = Date()
    ) {
        self.mode = mode
        self.daemonPID = daemonPID
        self.mihomoPID = mihomoPID
        self.mihomoRunning = mihomoRunning
        self.guardianTUNInterface = guardianTUNInterface
        self.routesEngaged = routesEngaged
        self.vpnTUNActive = vpnTUNActive
        self.vpnRulesHealthy = vpnRulesHealthy
        self.managedAppCount = managedAppCount
        self.reason = reason
        self.updatedAt = updatedAt
    }

    public var isProtectingOfflineApps: Bool {
        mode == .blocking && mihomoRunning && routesEngaged
    }
}

public struct GuardianIPCRequest: Codable, Sendable {
    public var op: String
    public var config: GuardianConfig?

    public init(op: String, config: GuardianConfig? = nil) {
        self.op = op
        self.config = config
    }
}

public struct GuardianIPCResponse: Codable, Sendable {
    public var ok: Bool
    public var status: GuardianStatus?
    public var error: String?

    public init(ok: Bool, status: GuardianStatus? = nil, error: String? = nil) {
        self.ok = ok
        self.status = status
        self.error = error
    }
}
