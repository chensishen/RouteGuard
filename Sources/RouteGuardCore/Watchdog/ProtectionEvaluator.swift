import Foundation

public struct ProtectionSnapshot: Sendable, Equatable {
    public var coreReachable: Bool
    public var consecutiveUnreachable: Int
    public var tunEnabled: Bool
    public var ruleModeActive: Bool
    public var ruleValid: Bool?
    public var armed: Bool

    public init(
        coreReachable: Bool,
        consecutiveUnreachable: Int,
        tunEnabled: Bool,
        ruleModeActive: Bool = true,
        ruleValid: Bool?,
        armed: Bool
    ) {
        self.coreReachable = coreReachable
        self.consecutiveUnreachable = consecutiveUnreachable
        self.tunEnabled = tunEnabled
        self.ruleModeActive = ruleModeActive
        self.ruleValid = ruleValid
        self.armed = armed
    }
}

public enum ProtectionEvaluator {
    public static let unreachableThreshold = 2

    public static func lostReason(_ s: ProtectionSnapshot) -> (type: AlertType, reason: String)? {
        if !s.coreReachable {
            return s.consecutiveUnreachable >= unreachableThreshold
                ? (.coreDown, "Clash 控制接口不可达（VPN 未启动或内核已停止）") : nil
        }
        if !s.tunEnabled {
            return (.tunOff, "VPN TUN 已关闭，流量不再经过 Clash")
        }
        if !s.ruleModeActive {
            return (.ruleMissing, "Clash 当前处于非规则模式（Direct/Global），受管规则已失效")
        }
        if s.armed, s.ruleValid == false {
            return (.ruleMissing, "置顶规则 RULE-SET,managed-apps 已失效（可能切换了配置或订阅刷新）")
        }
        return nil
    }

    public static func isRecovered(
        coreReachable: Bool,
        tunEnabled: Bool,
        ruleModeActive: Bool = true,
        ruleValid: Bool?,
        armed: Bool
    ) -> Bool {
        coreReachable && tunEnabled && ruleModeActive && (ruleValid == true || !armed)
    }
}
