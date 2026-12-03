import Foundation

public enum CoreDownAction: String, Codable, Sendable, CaseIterable, Identifiable {
    case blockNetwork = "block_network"
    case quit
    case disconnectOnly = "disconnect_only"
    case freeze

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .blockNetwork: return "守护断网保护（推荐 · 不关应用、不冻结、零本地泄漏）"
        case .quit: return "自动退出受管应用（强退进程防本地泄漏）"
        case .disconnectOnly: return "仅断开连接并告警（关 VPN 时无法拦直连）"
        case .freeze: return "冻结应用进程 (SIGSTOP)"
        }
    }
}

public enum AppRouteMode: String, Codable, Sendable, CaseIterable, Identifiable {
    case enforceWG = "enforce_wg"
    case block = "block"
    case disabled = "disabled"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .enforceWG: return "走线路"
        case .block: return "断网"
        case .disabled: return "关闭"
        }
    }
}

public enum AccessMode: String, Codable, Sendable, CaseIterable, Identifiable {
    case flClashController = "flclash_controller"
    case vergeController = "verge_controller"
    case standaloneCore = "standalone_core"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .flClashController: return "FlClash 控制接口"
        case .vergeController: return "Clash Verge 控制接口"
        case .standaloneCore: return "独立 Mihomo 内核 (预留)"
        }
    }

    public var clientDisplayName: String {
        switch self {
        case .flClashController: return "FlClash"
        case .vergeController: return "Clash Verge"
        case .standaloneCore: return "Mihomo"
        }
    }
}

public enum TimeRange: String, Codable, Sendable, CaseIterable, Identifiable {
    case today
    case sevenDays
    case thirtyDays

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .today: return "今日"
        case .sevenDays: return "近 7 天"
        case .thirtyDays: return "近 30 天"
        }
    }

    public var daysCount: Int {
        switch self {
        case .today: return 1
        case .sevenDays: return 7
        case .thirtyDays: return 30
        }
    }
}

public struct ManagedApp: Identifiable, Codable, Hashable, Sendable {
    public var id: String
    public var name: String
    public var bundleID: String
    public var bundlePath: String
    public var extraPaths: [String]
    public var enabled: Bool
    public var blockNetwork: Bool
    public var createdAt: Date

    public var routeMode: AppRouteMode {
        get {
            if blockNetwork { return .block }
            return enabled ? .enforceWG : .disabled
        }
        set {
            switch newValue {
            case .enforceWG:
                enabled = true
                blockNetwork = false
            case .block:
                enabled = true
                blockNetwork = true
            case .disabled:
                enabled = false
                blockNetwork = false
            }
        }
    }

    public init(
        id: String = UUID().uuidString,
        name: String,
        bundleID: String,
        bundlePath: String,
        extraPaths: [String] = [],
        enabled: Bool = true,
        blockNetwork: Bool = false,
        createdAt: Date = Date()
    ) {
        self.id = id
        self.name = name
        self.bundleID = bundleID
        self.bundlePath = Self.normalizePath(bundlePath)
        self.extraPaths = extraPaths.map(Self.normalizePath).filter { !$0.isEmpty }
        self.enabled = enabled
        self.blockNetwork = blockNetwork
        self.createdAt = createdAt
    }

    public static func normalizePath(_ path: String) -> String {
        let trimmed = path.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        return (trimmed as NSString).standardizingPath
    }
}

public struct AppSettings: Codable, Hashable, Sendable {
    public var accessMode: AccessMode
    public var clashAPIURL: String
    public var ruleProviderName: String
    public var ruleProviderPath: String
    public var blockRuleProviderName: String
    public var blockRuleProviderPath: String
    public var wgOutboundName: String
    public var expectedEgressIP: String
    public var onCoreDown: CoreDownAction
    public var allowLAN: Bool
    public var masterEnabled: Bool
    public var blockAllManaged: Bool
    public var launchAtLogin: Bool
    public var onboardingCompleted: Bool

    /// Semantic toggle for the configured dedicated WireGuard line:
    /// - `true`: all enabled managed apps are forced through `wgOutboundName`
    /// - `false`: the line is turned off and all enabled managed apps are disconnected via `REJECT`
    public var lineEnabled: Bool {
        get { !blockAllManaged }
        set { blockAllManaged = !newValue }
    }

    public init(
        accessMode: AccessMode = .flClashController,
        clashAPIURL: String = "http://127.0.0.1:9090",
        ruleProviderName: String = "managed-apps",
        ruleProviderPath: String = AppSettings.defaultRuleProviderPath(),
        blockRuleProviderName: String = "managed-apps-block",
        blockRuleProviderPath: String = AppSettings.defaultBlockRuleProviderPath(),
        wgOutboundName: String = "",
        expectedEgressIP: String = "",
        onCoreDown: CoreDownAction = .blockNetwork,
        allowLAN: Bool = false,
        masterEnabled: Bool = true,
        blockAllManaged: Bool = false,
        launchAtLogin: Bool = false,
        onboardingCompleted: Bool = false
    ) {
        self.accessMode = accessMode
        self.clashAPIURL = clashAPIURL
        self.ruleProviderName = ruleProviderName
        self.ruleProviderPath = ruleProviderPath
        self.blockRuleProviderName = blockRuleProviderName
        self.blockRuleProviderPath = blockRuleProviderPath
        self.wgOutboundName = wgOutboundName
        self.expectedEgressIP = expectedEgressIP
        self.onCoreDown = onCoreDown
        self.allowLAN = allowLAN
        self.masterEnabled = masterEnabled
        self.blockAllManaged = blockAllManaged
        self.launchAtLogin = launchAtLogin
        self.onboardingCompleted = onboardingCompleted
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.accessMode = try c.decodeIfPresent(AccessMode.self, forKey: .accessMode) ?? .flClashController
        self.clashAPIURL = try c.decodeIfPresent(String.self, forKey: .clashAPIURL) ?? "http://127.0.0.1:9090"
        self.ruleProviderName = try c.decodeIfPresent(String.self, forKey: .ruleProviderName) ?? "managed-apps"
        self.ruleProviderPath = try c.decodeIfPresent(String.self, forKey: .ruleProviderPath) ?? AppSettings.defaultRuleProviderPath()
        self.blockRuleProviderName = try c.decodeIfPresent(String.self, forKey: .blockRuleProviderName) ?? "managed-apps-block"
        self.blockRuleProviderPath = try c.decodeIfPresent(String.self, forKey: .blockRuleProviderPath) ?? AppSettings.defaultBlockRuleProviderPath()
        self.wgOutboundName = try c.decodeIfPresent(String.self, forKey: .wgOutboundName) ?? ""
        self.expectedEgressIP = try c.decodeIfPresent(String.self, forKey: .expectedEgressIP) ?? ""
        self.onCoreDown = try c.decodeIfPresent(CoreDownAction.self, forKey: .onCoreDown) ?? .blockNetwork
        self.allowLAN = try c.decodeIfPresent(Bool.self, forKey: .allowLAN) ?? false
        self.masterEnabled = try c.decodeIfPresent(Bool.self, forKey: .masterEnabled) ?? true
        self.blockAllManaged = try c.decodeIfPresent(Bool.self, forKey: .blockAllManaged) ?? false
        self.launchAtLogin = try c.decodeIfPresent(Bool.self, forKey: .launchAtLogin) ?? false
        self.onboardingCompleted = try c.decodeIfPresent(Bool.self, forKey: .onboardingCompleted) ?? false
    }

    public static func defaultAppSupportDir() -> URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support", isDirectory: true)
        return base.appendingPathComponent("RouteGuard", isDirectory: true)
    }

    public static func flClashSupportDir(
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
    ) -> URL {
        homeDirectory.appendingPathComponent("Library/Application Support/com.follow.clash", isDirectory: true)
    }

    public static func flClashSafeRuleProviderPath(
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
    ) -> String {
        flClashSupportDir(homeDirectory: homeDirectory)
            .appendingPathComponent("routeguard-managed-apps.yaml")
            .path
    }

    public static func flClashSafeBlockRuleProviderPath(
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
    ) -> String {
        flClashSupportDir(homeDirectory: homeDirectory)
            .appendingPathComponent("routeguard-managed-apps-block.yaml")
            .path
    }

    public static func clashVergeSupportDir(
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
    ) -> URL {
        homeDirectory.appendingPathComponent("Library/Application Support/io.github.clash-verge-rev.clash-verge-rev", isDirectory: true)
    }

    public static func clashVergeSafeRuleProviderPath(
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
    ) -> String {
        clashVergeSupportDir(homeDirectory: homeDirectory)
            .appendingPathComponent("routeguard-managed-apps.yaml")
            .path
    }

    public static func clashVergeSafeBlockRuleProviderPath(
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
    ) -> String {
        clashVergeSupportDir(homeDirectory: homeDirectory)
            .appendingPathComponent("routeguard-managed-apps-block.yaml")
            .path
    }

    public static func defaultRuleProviderPath() -> String {
        let flClashDir = flClashSupportDir()
        if FileManager.default.fileExists(atPath: flClashDir.path) {
            return flClashSafeRuleProviderPath()
        }
        let vergeDir = clashVergeSupportDir()
        if FileManager.default.fileExists(atPath: vergeDir.path) {
            return clashVergeSafeRuleProviderPath()
        }
        return defaultAppSupportDir()
            .appendingPathComponent("rules", isDirectory: true)
            .appendingPathComponent("managed-apps.yaml")
            .path
    }

    public static func defaultBlockRuleProviderPath() -> String {
        let flClashDir = flClashSupportDir()
        if FileManager.default.fileExists(atPath: flClashDir.path) {
            return flClashSafeBlockRuleProviderPath()
        }
        let vergeDir = clashVergeSupportDir()
        if FileManager.default.fileExists(atPath: vergeDir.path) {
            return clashVergeSafeBlockRuleProviderPath()
        }
        return defaultAppSupportDir()
            .appendingPathComponent("rules", isDirectory: true)
            .appendingPathComponent("managed-apps-block.yaml")
            .path
    }

    public static func defaultDatabasePath() -> String {
        defaultAppSupportDir()
            .appendingPathComponent("routeguard.sqlite")
            .path
    }
}

public struct TrafficBucket: Codable, Hashable, Sendable {
    public var appID: String
    public var hourTS: Int64
    public var upBytes: Int64
    public var downBytes: Int64
    public var connCount: Int64
    public var viaWGUp: Int64
    public var viaWGDown: Int64
    public var offRouteConn: Int64

    public init(
        appID: String,
        hourTS: Int64,
        upBytes: Int64 = 0,
        downBytes: Int64 = 0,
        connCount: Int64 = 0,
        viaWGUp: Int64 = 0,
        viaWGDown: Int64 = 0,
        offRouteConn: Int64 = 0
    ) {
        self.appID = appID
        self.hourTS = hourTS
        self.upBytes = upBytes
        self.downBytes = downBytes
        self.connCount = connCount
        self.viaWGUp = viaWGUp
        self.viaWGDown = viaWGDown
        self.offRouteConn = offRouteConn
    }
}

public struct DailyTrafficBucket: Codable, Hashable, Sendable {
    public var appID: String
    public var day: String
    public var upBytes: Int64
    public var downBytes: Int64
    public var connCount: Int64
    public var viaWGUp: Int64
    public var viaWGDown: Int64
    public var offRouteConn: Int64

    public init(
        appID: String,
        day: String,
        upBytes: Int64 = 0,
        downBytes: Int64 = 0,
        connCount: Int64 = 0,
        viaWGUp: Int64 = 0,
        viaWGDown: Int64 = 0,
        offRouteConn: Int64 = 0
    ) {
        self.appID = appID
        self.day = day
        self.upBytes = upBytes
        self.downBytes = downBytes
        self.connCount = connCount
        self.viaWGUp = viaWGUp
        self.viaWGDown = viaWGDown
        self.offRouteConn = offRouteConn
    }
}

public struct TrafficPoint: Identifiable, Hashable, Sendable {
    public var id: String { "\(timestamp.timeIntervalSince1970)-\(label)" }
    public var timestamp: Date
    public var label: String
    public var upBytes: Int64
    public var downBytes: Int64
    public var viaWGUp: Int64
    public var viaWGDown: Int64
    public var connCount: Int64
    public var offRouteConn: Int64

    public init(
        timestamp: Date,
        label: String,
        upBytes: Int64,
        downBytes: Int64,
        viaWGUp: Int64,
        viaWGDown: Int64,
        connCount: Int64,
        offRouteConn: Int64
    ) {
        self.timestamp = timestamp
        self.label = label
        self.upBytes = upBytes
        self.downBytes = downBytes
        self.viaWGUp = viaWGUp
        self.viaWGDown = viaWGDown
        self.connCount = connCount
        self.offRouteConn = offRouteConn
    }
}

public struct AppTrafficSummary: Identifiable, Hashable, Sendable {
    public var id: String { appID }
    public var appID: String
    public var upBytes: Int64
    public var downBytes: Int64
    public var viaWGUp: Int64
    public var viaWGDown: Int64
    public var connCount: Int64
    public var offRouteConn: Int64

    public var totalBytes: Int64 { upBytes + downBytes }
    public var viaWGTotalBytes: Int64 { viaWGUp + viaWGDown }
    public var nonWGTotalBytes: Int64 { max(0, totalBytes - viaWGTotalBytes) }
}

public struct HostStat: Identifiable, Codable, Hashable, Sendable {
    public var id: String { "\(appID)|\(day)|\(host)" }
    public var appID: String
    public var day: String
    public var host: String
    public var upBytes: Int64
    public var downBytes: Int64

    public var totalBytes: Int64 { upBytes + downBytes }

    public init(appID: String, day: String, host: String, upBytes: Int64 = 0, downBytes: Int64 = 0) {
        self.appID = appID
        self.day = day
        self.host = host
        self.upBytes = upBytes
        self.downBytes = downBytes
    }
}

public struct AggregatedHostStat: Identifiable, Hashable, Sendable {
    public var id: String { host }
    public var host: String
    public var upBytes: Int64
    public var downBytes: Int64
    public var totalBytes: Int64 { upBytes + downBytes }
}

public enum AlertType: String, Codable, Sendable, CaseIterable {
    case offRoute = "off_route"
    case coreDown = "core_down"
    case ruleMissing = "rule_missing"
    case tunOff = "tun_off"
    case egressMismatch = "egress_mismatch"
    case bypassSuspected = "bypass_suspected"
    case outboundFallback = "outbound_fallback"
    case ipv6Enabled = "ipv6_enabled"
    case dnsLeakRisk = "dns_leak_risk"

    public var displayName: String {
        switch self {
        case .offRoute: return "路由偏离"
        case .coreDown: return "内核掉线"
        case .ruleMissing: return "规则缺失或未置顶"
        case .tunOff: return "TUN 未启用"
        case .egressMismatch: return "出口 IP 异常"
        case .bypassSuspected: return "疑似旁路泄漏"
        case .outboundFallback: return "出站为可回退策略组"
        case .ipv6Enabled: return "IPv6 未关闭"
        case .dnsLeakRisk: return "DNS 未遵循规则"
        }
    }
}

public struct AlertRecord: Identifiable, Codable, Hashable, Sendable {
    public var id: Int64
    public var ts: Date
    public var appID: String?
    public var type: AlertType
    public var detail: String

    public init(id: Int64 = 0, ts: Date = Date(), appID: String? = nil, type: AlertType, detail: String) {
        self.id = id
        self.ts = ts
        self.appID = appID
        self.type = type
        self.detail = detail
    }
}

public enum SystemHealthLevel: String, Sendable {
    case healthy
    case warning
    case critical

    public var displayName: String {
        switch self {
        case .healthy: return "运行正常"
        case .warning: return "部分异常"
        case .critical: return "内核或线路中断"
        }
    }
}

public struct HealthCheckItem: Identifiable, Hashable, Sendable {
    public var id: String
    public var title: String
    public var passed: Bool
    public var severity: SystemHealthLevel
    public var message: String

    public init(id: String, title: String, passed: Bool, severity: SystemHealthLevel, message: String) {
        self.id = id
        self.title = title
        self.passed = passed
        self.severity = severity
        self.message = message
    }
}

public struct SystemHealthStatus: Hashable, Sendable {
    public var level: SystemHealthLevel
    public var coreReachable: Bool
    public var coreVersion: String
    public var tunEnabled: Bool
    public var tunDevice: String
    public var tunAddresses: [String]
    public var rulePlacedTop: Bool
    public var ruleStatusMessage: String
    public var outboundValid: Bool
    public var outboundType: String
    public var outboundDelayMs: Int?
    public var ipv6Disabled: Bool
    public var dnsRespectRules: Bool?
    public var frozenPIDCount: Int
    public var items: [HealthCheckItem]
    public var checkedAt: Date

    public static let initial = SystemHealthStatus(
        level: .warning,
        coreReachable: false,
        coreVersion: "",
        tunEnabled: false,
        tunDevice: "",
        tunAddresses: [],
        rulePlacedTop: false,
        ruleStatusMessage: "尚未检查",
        outboundValid: false,
        outboundType: "",
        outboundDelayMs: nil,
        ipv6Disabled: true,
        dnsRespectRules: nil,
        frozenPIDCount: 0,
        items: [],
        checkedAt: .distantPast
    )
}

public enum AppEnforcementState: String, Hashable, Sendable {
    case enforced
    case blocked
    case disabled
    case impaired
    case frozen

    public var displayName: String {
        switch self {
        case .enforced: return "已强制"
        case .blocked: return "已断网"
        case .disabled: return "已关闭"
        case .impaired: return "线路异常"
        case .frozen: return "已冻结"
        }
    }
}

public struct LiveConnectionSummary: Identifiable, Hashable, Sendable {
    public var id: String
    public var appID: String
    public var host: String
    public var destinationIP: String
    public var destinationPort: String
    public var network: String
    public var chains: [String]
    public var actualOutbound: String
    public var rule: String
    public var rulePayload: String
    public var uploadBytes: Int64
    public var downloadBytes: Int64
    public var isViaWG: Bool
    public var isViaGroup: Bool
    public var matchedManagedRule: Bool
    public var isOffRoute: Bool
}

public struct AppLiveState: Hashable, Sendable {
    public var appID: String
    public var activeConnectionCount: Int
    public var currentOutbounds: [String]
    public var hasOffRoute: Bool
    public var routedViaGroup: Bool
    public var lastSeenAt: Date?

    public static func empty(appID: String) -> AppLiveState {
        AppLiveState(
            appID: appID,
            activeConnectionCount: 0,
            currentOutbounds: [],
            hasOffRoute: false,
            routedViaGroup: false,
            lastSeenAt: nil
        )
    }
}

public struct EgressProbeResult: Codable, Hashable, Sendable {
    public var ip: String?
    public var provider: String?
    public var latencyMs: Int
    public var error: String?
    public var checkedAt: Date

    public var isSuccess: Bool { ip != nil && error == nil }

    public init(ip: String?, provider: String?, latencyMs: Int, error: String?, checkedAt: Date = Date()) {
        self.ip = ip
        self.provider = provider
        self.latencyMs = latencyMs
        self.error = error
        self.checkedAt = checkedAt
    }
}

public struct BypassSuspect: Identifiable, Hashable, Sendable {
    public var id: String { "\(pid)-\(fd)-\(localEndpoint)-\(remoteEndpoint)" }
    public var pid: Int32
    public var command: String
    public var fd: String
    public var protocolName: String
    public var localEndpoint: String
    public var remoteEndpoint: String
    public var state: String
    public var appID: String?
    public var appName: String?
    public var detectedAt: Date

    public init(
        pid: Int32,
        command: String,
        fd: String,
        protocolName: String,
        localEndpoint: String,
        remoteEndpoint: String,
        state: String,
        appID: String? = nil,
        appName: String? = nil,
        detectedAt: Date = Date()
    ) {
        self.pid = pid
        self.command = command
        self.fd = fd
        self.protocolName = protocolName
        self.localEndpoint = localEndpoint
        self.remoteEndpoint = remoteEndpoint
        self.state = state
        self.appID = appID
        self.appName = appName
        self.detectedAt = detectedAt
    }
}

public enum DateFormatting {
    public static func hourBucketTimestamp(for date: Date) -> Int64 {
        let ts = Int64(date.timeIntervalSince1970)
        return ts - (ts % 3600)
    }

    public static func dayString(for date: Date, calendar: Calendar = .current) -> String {
        let comps = calendar.dateComponents([.year, .month, .day], from: date)
        return String(format: "%04d-%02d-%02d", comps.year ?? 1970, comps.month ?? 1, comps.day ?? 1)
    }

    public static func formatBytes(_ bytes: Int64) -> String {
        let value = Double(max(0, bytes))
        if value < 1024 {
            return "\(Int64(value)) B"
        } else if value < 1024 * 1024 {
            return String(format: "%.1f KB", value / 1024.0)
        } else if value < 1024 * 1024 * 1024 {
            return String(format: "%.2f MB", value / (1024.0 * 1024.0))
        } else {
            return String(format: "%.2f GB", value / (1024.0 * 1024.0 * 1024.0))
        }
    }
}
