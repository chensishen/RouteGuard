import Foundation

public struct GuardianEvaluationInput: Equatable, Sendable {
    public var masterEnabled: Bool
    public var enabledAppCount: Int
    public var lineEnabled: Bool
    public var vpnCoreReachable: Bool
    public var vpnTUNActive: Bool
    public var vpnRuleModeActive: Bool
    public var vpnRulesHealthy: Bool

    public init(
        masterEnabled: Bool,
        enabledAppCount: Int,
        lineEnabled: Bool = true,
        vpnCoreReachable: Bool,
        vpnTUNActive: Bool,
        vpnRuleModeActive: Bool,
        vpnRulesHealthy: Bool
    ) {
        self.masterEnabled = masterEnabled
        self.enabledAppCount = enabledAppCount
        self.lineEnabled = lineEnabled
        self.vpnCoreReachable = vpnCoreReachable
        self.vpnTUNActive = vpnTUNActive
        self.vpnRuleModeActive = vpnRuleModeActive
        self.vpnRulesHealthy = vpnRulesHealthy
    }
}

public struct GuardianDecision: Equatable, Sendable {
    public var mode: GuardianMode
    public var shouldEngageOverrideRoutes: Bool
    public var shouldKeepUnderlayRoute: Bool
    public var reason: String

    public init(
        mode: GuardianMode,
        shouldEngageOverrideRoutes: Bool,
        shouldKeepUnderlayRoute: Bool,
        reason: String
    ) {
        self.mode = mode
        self.shouldEngageOverrideRoutes = shouldEngageOverrideRoutes
        self.shouldKeepUnderlayRoute = shouldKeepUnderlayRoute
        self.reason = reason
    }
}

public enum GuardianDecisionEngine {
    public static func evaluate(_ input: GuardianEvaluationInput) -> GuardianDecision {
        guard input.masterEnabled else {
            return GuardianDecision(
                mode: .paused,
                shouldEngageOverrideRoutes: false,
                shouldKeepUnderlayRoute: false,
                reason: "全局管控已暂停"
            )
        }
        guard input.enabledAppCount > 0 else {
            return GuardianDecision(
                mode: .paused,
                shouldEngageOverrideRoutes: false,
                shouldKeepUnderlayRoute: false,
                reason: "暂无启用的受管应用"
            )
        }

        if input.vpnCoreReachable && input.vpnTUNActive && input.vpnRuleModeActive && input.vpnRulesHealthy {
            return GuardianDecision(
                mode: .yieldedToVPN,
                shouldEngageOverrideRoutes: false,
                shouldKeepUnderlayRoute: true,
                reason: input.lineEnabled
                    ? "VPN TUN 与置顶规则正常，受管应用流量已交由专属线路"
                    : "VPN TUN 正常，专属线路已手动关闭，由 Clash REJECT 断网"
            )
        }

        let reason: String
        if !input.vpnCoreReachable {
            reason = "VPN 未启动或内核未运行，已阻断 \(input.enabledAppCount) 个受管应用联网（其他应用正常）"
        } else if !input.vpnTUNActive {
            reason = "VPN 已关闭（TUN 未运行），已阻断 \(input.enabledAppCount) 个受管应用联网（其他应用正常）"
        } else if !input.vpnRuleModeActive {
            reason = "VPN 当前处于非 Rule 模式，已接管并阻断 \(input.enabledAppCount) 个受管应用联网以防走本地连接"
        } else {
            reason = "VPN 置顶规则或指定出站异常，已接管并阻断 \(input.enabledAppCount) 个受管应用联网以防泄漏"
        }

        return GuardianDecision(
            mode: .blocking,
            shouldEngageOverrideRoutes: true,
            shouldKeepUnderlayRoute: true,
            reason: reason
        )
    }

    /// Decides whether a Guardian config change requires a system DNS cache flush.
    ///
    /// The system resolver keeps answering with Clash Fake-IPs (`198.18.x.x`) for a while after the rules that
    /// routed them change. Those addresses are then rejected or mis-routed, so an app that just left control
    /// cannot reach the local network until the cache is cleared. Every path that releases apps must flush:
    /// an app being disabled, the master switch going off, or the Guardian leaving blocking mode.
    public static func shouldFlushDNSCacheOnConfigChange(
        appWasDisabled: Bool,
        masterDisabled: Bool,
        wasBlocking: Bool
    ) -> Bool {
        appWasDisabled || masterDisabled || wasBlocking
    }
}
