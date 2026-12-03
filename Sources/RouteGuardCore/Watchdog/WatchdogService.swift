import Foundation

public struct WatchdogNotificationEvent: Sendable {
    public var title: String
    public var body: String
    public var type: AlertType
    public var leakedSuspects: [BypassSuspect]

    public init(
        title: String,
        body: String,
        type: AlertType,
        leakedSuspects: [BypassSuspect] = []
    ) {
        self.title = title
        self.body = body
        self.type = type
        self.leakedSuspects = leakedSuspects
    }
}

public actor WatchdogService {
    private let apiClient: ClashAPIClient
    private let database: DatabaseManager
    private let processMonitor: CoreProcessMonitor
    private let processController: ProcessController

    private var protectionLost = false
    private var lostType: AlertType?
    private var lostReason: String?
    private var armed = false
    private var lastRuleValid: Bool?
    private var consecutiveUnreachable = 0
    private var manualOverride = false
    private var lastObservedReachable: Bool?
    private var lastObservedTUNEnabled: Bool?
    private var lastObservedRuleModeActive: Bool?
    private var vpnConnectivityChanged = false

    private var lastDelayCheckAt: Date = .distantPast
    private var lastDelayMs: Int?
    private var consecutiveDelayFailures = 0
    private var lineDownBlocked = false
    private var lastRecordedAlertAt: [AlertType: Date] = [:]
    private var lastVergeAutoRepairAt: Date = .distantPast
    /// Number of config reloads currently in flight (they may nest: the watchdog's own self-heal reload can
    /// overlap an app-driven one). Mihomo parks the controller during `PUT /configs`, so a delay probe issued
    /// concurrently returns HTTP 504 even when the WireGuard line is healthy.
    private var activeConfigReloads = 0
    private var isReloadingConfig: Bool { activeConfigReloads > 0 }
    private var delayProbeSuppressedUntil: Date = .distantPast

    /// Delay-test budgets must exceed Mihomo's own `timeout` query value, otherwise a slow-but-alive probe is
    /// cut off client-side and counted as a line failure.
    public static let delayProbeTimeoutMs = 5000
    private static let delayProbeCooldown: TimeInterval = 6

    public init(
        apiClient: ClashAPIClient,
        database: DatabaseManager,
        processMonitor: CoreProcessMonitor,
        processController: ProcessController
    ) {
        self.apiClient = apiClient
        self.database = database
        self.processMonitor = processMonitor
        self.processController = processController
    }

    public func isProtectionLost() -> Bool {
        protectionLost
    }

    public func isLineDownBlocked() -> Bool {
        lineDownBlocked
    }

    public func currentLostReason() -> String? {
        lostReason
    }

    public func currentLostType() -> AlertType? {
        lostType
    }

    public func consumeVPNConnectivityChange() -> Bool {
        let changed = vpnConnectivityChanged
        vpnConnectivityChanged = false
        return changed
    }

    public func liveVPNStatus() -> (coreReachable: Bool, tunEnabled: Bool, ruleModeActive: Bool)? {
        guard let reachable = lastObservedReachable,
              let tunEnabled = lastObservedTUNEnabled,
              let ruleModeActive = lastObservedRuleModeActive else {
            return nil
        }
        return (reachable, tunEnabled, ruleModeActive)
    }

    private func enterProtectionLost(
        type: AlertType,
        reason: String,
        enabledApps: [ManagedApp],
        settings: AppSettings,
        guardianProtecting: Bool = false
    ) async -> WatchdogNotificationEvent {
        protectionLost = true
        lostType = type
        lostReason = reason
        manualOverride = false

        var detail = reason
        var title = "线路保护失效，已切断受管应用网络"
        if settings.masterEnabled && !enabledApps.isEmpty {
            switch settings.onCoreDown {
            case .blockNetwork:
                let closed = (try? await apiClient.closeConnections { conn in
                    guard let path = conn.metadata.processPath, !path.isEmpty else { return false }
                    return AppPathMatcher.match(processPath: path, apps: enabledApps) != nil
                }) ?? 0
                await syncBlockOnlyRulesIfReachable(apps: enabledApps, settings: settings)
                if guardianProtecting {
                    title = "VPN 已关闭，受管应用已自动断网"
                    detail += "；内置断网保护已阻断所选受管应用（其他应用正常使用本地网络）"
                } else {
                    title = "VPN 已关闭，请启用内置断网保护"
                    detail += "；已断开 \(closed) 条 Clash 连接（未关闭应用），请点击启用「内置断网保护」以在无 VPN 时阻断所选受管应用"
                }
            case .disconnectOnly:
                let closed = (try? await apiClient.closeConnections { conn in
                    guard let path = conn.metadata.processPath, !path.isEmpty else { return false }
                    return AppPathMatcher.match(processPath: path, apps: enabledApps) != nil
                }) ?? 0
                detail += "；已断开 \(closed) 条 Clash 连接（未冻结应用界面）"
                title = "线路保护失效，已断开受管连接"
            case .freeze:
                let summary = processController.freeze(apps: enabledApps)
                detail += "；已冻结 \(summary.affectedPIDs.count) 个受管进程（涉及 \(summary.affectedAppIDs.count) 个应用）"
            case .quit:
                _ = try? await apiClient.closeConnections { conn in
                    guard let path = conn.metadata.processPath, !path.isEmpty else { return false }
                    return AppPathMatcher.match(processPath: path, apps: enabledApps) != nil
                }
                let summary = processController.forceQuit(apps: enabledApps)
                detail += "；已自动退出 \(summary.affectedPIDs.count) 个受管进程（涉及 \(summary.affectedAppIDs.count) 个应用），防止走本地连接"
                title = "VPN / 线路保护失效，已退出受管应用防泄漏"
            }
        }

        try? await database.insertAlert(AlertRecord(ts: Date(), appID: nil, type: type, detail: detail))

        return WatchdogNotificationEvent(
            title: title,
            body: detail,
            type: type
        )
    }

    public func evaluateProtection(
        apps: [ManagedApp],
        settings: AppSettings,
        egressProbePath: String?,
        guardianProtecting: Bool = false
    ) async -> WatchdogNotificationEvent? {
        let enabledApps = apps.filter(\.enabled)
        let hasConfiguredOutbound = !settings.wgOutboundName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        let effectiveArmed = armed || hasConfiguredOutbound
        let configured = settings.onboardingCompleted
            || hasConfiguredOutbound
            || armed
        let active = settings.masterEnabled && !enabledApps.isEmpty && configured

        if !active {
            if protectionLost {
                let resumed = processController.resumeAllFrozen()
                protectionLost = false
                lostType = nil
                lostReason = nil
                manualOverride = false
                let body = resumed.affectedPIDs.isEmpty
                    ? "全局管控已关闭或无受管应用，保护告警已清除"
                    : "全局管控已关闭或无受管应用，已解冻 \(resumed.affectedPIDs.count) 个受管应用进程"
                return WatchdogNotificationEvent(
                    title: resumed.affectedPIDs.isEmpty ? "保护告警已清除" : "已解除冻结",
                    body: body,
                    type: .coreDown
                )
            }
            return nil
        }

        var reachable = false
        var tunEnabled = false
        var ruleModeActive = true
        var tunAddresses: [String] = []
        do {
            let cfg = try await apiClient.getConfigs()
            reachable = true
            let modeLower = (cfg.mode ?? "rule").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            ruleModeActive = modeLower.isEmpty || modeLower == "rule"
            let tunConfigEnabled = cfg.tun?.enable ?? false
            let tunDevice = cfg.tun?.device ?? ""
            tunAddresses = cfg.tun?.inet4Address ?? []
            let tunInterfaceLive = BypassInspector.isTUNInterfaceActive(
                device: tunDevice,
                configuredCIDRs: tunAddresses
            )
            tunEnabled = tunConfigEnabled && tunInterfaceLive
            consecutiveUnreachable = 0
        } catch {
            reachable = false
            consecutiveUnreachable += 1
        }

        if lastObservedReachable != reachable || lastObservedTUNEnabled != tunEnabled || lastObservedRuleModeActive != ruleModeActive {
            vpnConnectivityChanged = true
            lastObservedReachable = reachable
            lastObservedTUNEnabled = tunEnabled
            lastObservedRuleModeActive = ruleModeActive
        }
        if !reachable || !tunEnabled {
            lastRuleValid = nil
        }

        if !protectionLost {
            if reachable && tunEnabled && ruleModeActive && effectiveArmed && lastRuleValid == nil {
                let effectiveBlockAll = settings.blockAllManaged || lineDownBlocked
                let wgAppsCount = (settings.masterEnabled && !effectiveBlockAll) ? enabledApps.count : 0
                let expectedMinRules = wgAppsCount + (egressProbePath != nil ? 1 : 0)
                if let rules = try? await apiClient.getRules(),
                   let providers = try? await apiClient.getRuleProviders(),
                   let proxies = try? await apiClient.getProxies() {
                    let evaluated = await evaluateAndSelfHealPlacement(
                        apps: apps,
                        enabledApps: enabledApps,
                        settings: settings,
                        egressProbePath: egressProbePath,
                        expectedMinRuleCount: expectedMinRules,
                        effectiveBlockAll: effectiveBlockAll,
                        initialRules: rules,
                        initialProviders: providers,
                        initialProxies: proxies
                    )
                    lastRuleValid = evaluated.placement.isFullyValid
                    if evaluated.placement.isFullyValid {
                        armed = true
                    }
                }
            }
            let snapshot = ProtectionSnapshot(
                coreReachable: reachable,
                consecutiveUnreachable: consecutiveUnreachable,
                tunEnabled: tunEnabled,
                ruleModeActive: ruleModeActive,
                ruleValid: lastRuleValid,
                armed: effectiveArmed
            )
            if let (type, reason) = ProtectionEvaluator.lostReason(snapshot) {
                return await enterProtectionLost(
                    type: type,
                    reason: reason,
                    enabledApps: enabledApps,
                    settings: settings,
                    guardianProtecting: guardianProtecting
                )
            }
            return nil
        }

        if reachable && tunEnabled && ruleModeActive {
            let effectiveBlockAll = settings.blockAllManaged || lineDownBlocked
            let wgAppsCount = (settings.masterEnabled && !effectiveBlockAll) ? enabledApps.count : 0
            let expectedMinRules = wgAppsCount + (egressProbePath != nil ? 1 : 0)
            if let rules = try? await apiClient.getRules(),
               let providers = try? await apiClient.getRuleProviders(),
               let proxies = try? await apiClient.getProxies() {
                let evaluated = await evaluateAndSelfHealPlacement(
                    apps: apps,
                    enabledApps: enabledApps,
                    settings: settings,
                    egressProbePath: egressProbePath,
                    expectedMinRuleCount: expectedMinRules,
                    effectiveBlockAll: effectiveBlockAll,
                    initialRules: rules,
                    initialProviders: providers,
                    initialProxies: proxies
                )
                lastRuleValid = evaluated.placement.isFullyValid
            }

            if ProtectionEvaluator.isRecovered(
                coreReachable: reachable,
                tunEnabled: tunEnabled,
                ruleModeActive: ruleModeActive,
                ruleValid: lastRuleValid,
                armed: effectiveArmed
            ) {
                await syncRulesToLivePaths(apps: apps, settings: settings, egressProbePath: egressProbePath)
                _ = processMonitor.refreshMonitors()

                let knownSockets: Set<KnownClashSocket>
                if let snapshot = try? await apiClient.getConnections() {
                    knownSockets = BypassInspector.knownSockets(from: snapshot)
                } else {
                    knownSockets = []
                }
                let suspects = await BypassInspector.scan(
                    apps: enabledApps,
                    tunAddresses: tunAddresses,
                    allowLAN: settings.allowLAN,
                    knownClashSockets: knownSockets
                )
                let resumed = processController.resumeAllFrozen()

                protectionLost = false
                lostType = nil
                lostReason = nil
                manualOverride = false
                if lastRuleValid == true {
                    armed = true
                }

                var body = resumed.affectedPIDs.isEmpty
                    ? "线路保护已恢复，规则已同步"
                    : "已自动解冻 \(resumed.affectedPIDs.count) 个受管应用进程"
                if !suspects.isEmpty {
                    let appNames = Array(Set(suspects.compactMap { $0.appName ?? $0.command }))
                        .sorted()
                        .joined(separator: "、")
                    body += "；\(appNames) 在断线窗口内建立了直连连接，建议重启"
                }

                return WatchdogNotificationEvent(
                    title: "线路保护已恢复",
                    body: body,
                    type: .coreDown,
                    leakedSuspects: suspects
                )
            }
        }

        let currentSnapshot = ProtectionSnapshot(
            coreReachable: reachable,
            consecutiveUnreachable: max(consecutiveUnreachable, reachable ? 0 : ProtectionEvaluator.unreachableThreshold),
            tunEnabled: tunEnabled,
            ruleModeActive: ruleModeActive,
            ruleValid: lastRuleValid,
            armed: effectiveArmed
        )
        if let (newType, newReason) = ProtectionEvaluator.lostReason(currentSnapshot) {
            self.lostType = newType
            self.lostReason = newReason
        }

        if !manualOverride {
            switch settings.onCoreDown {
            case .blockNetwork:
                if reachable {
                    await syncBlockOnlyRulesIfReachable(apps: enabledApps, settings: settings)
                    _ = try? await apiClient.closeConnections { conn in
                        guard let path = conn.metadata.processPath, !path.isEmpty else { return false }
                        return AppPathMatcher.match(processPath: path, apps: enabledApps) != nil
                    }
                }
            case .disconnectOnly:
                if reachable {
                    _ = try? await apiClient.closeConnections { conn in
                        guard let path = conn.metadata.processPath, !path.isEmpty else { return false }
                        return AppPathMatcher.match(processPath: path, apps: enabledApps) != nil
                    }
                }
            case .freeze:
                _ = processController.freeze(apps: enabledApps)
            case .quit:
                _ = processController.forceQuit(apps: enabledApps)
            }
        }
        return nil
    }

    public func handleCoreProcessExited(
        info: CoreProcessInfo,
        apps: [ManagedApp],
        settings: AppSettings,
        guardianProtecting: Bool = false
    ) async -> WatchdogNotificationEvent? {
        // Check if any other core PID is still running
        let remaining = processMonitor.refreshMonitors()
        guard remaining.isEmpty else { return nil }
        if protectionLost { return nil }

        let enabledApps = apps.filter(\.enabled)
        let configured = settings.onboardingCompleted
            || !settings.wgOutboundName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || armed
        let active = settings.masterEnabled && !enabledApps.isEmpty && configured
        guard active else { return nil }

        return await enterProtectionLost(
            type: .coreDown,
            reason: "检测到 Clash 内核（\(info.name) PID \(info.pid)）已退出，TUN 路由已失效",
            enabledApps: enabledApps,
            settings: settings,
            guardianProtecting: guardianProtecting
        )
    }

    /// Enforces Kill Switch immediately when a managed app launches while protection is lost.
    public func handleAppLaunched(bundlePath: String, apps: [ManagedApp], settings: AppSettings) async -> WatchdogNotificationEvent? {
        guard protectionLost && !manualOverride, settings.masterEnabled else { return nil }
        let enabledApps = apps.filter(\.enabled)
        guard let matched = AppPathMatcher.match(processPath: bundlePath, apps: enabledApps) else {
            return nil
        }

        let summary: ProcessSignalSummary
        let actionLabel: String
        switch settings.onCoreDown {
        case .blockNetwork, .disconnectOnly:
            return nil
        case .freeze:
            summary = processController.freeze(apps: [matched])
            actionLabel = "冻结"
        case .quit:
            summary = processController.forceQuit(apps: [matched])
            actionLabel = "强制退出"
        }

        let detail = "线路保护失效期间「\(matched.name)」尝试启动，已自动\(actionLabel)（PID: \(summary.affectedPIDs.map(String.init).joined(separator: ","))）"
        try? await database.insertAlert(AlertRecord(ts: Date(), appID: matched.id, type: .coreDown, detail: detail))

        return WatchdogNotificationEvent(
            title: "已拦截保护失效期间启动的应用",
            body: detail,
            type: .coreDown
        )
    }

    public func resumeAllFrozenManually() -> ProcessSignalSummary {
        let summary = processController.resumeAllFrozen()
        if protectionLost {
            manualOverride = true
        }
        return summary
    }

    public func checkHealth(
        apps: [ManagedApp],
        settings: AppSettings,
        egressProbePath: String? = nil,
        forceDelayCheck: Bool = false
    ) async -> SystemHealthStatus {
        _ = processMonitor.refreshMonitors()

        let now = Date()
        var items: [HealthCheckItem] = []

        // 1. Check Clash API reachability
        let version: ClashVersion
        do {
            version = try await apiClient.getVersion()
            items.append(HealthCheckItem(
                id: "core",
                title: "Clash 内核连接",
                passed: true,
                severity: .healthy,
                message: "Mihomo \(version.version) 运行中"
            ))
        } catch {
            items.append(HealthCheckItem(
                id: "core",
                title: "Clash 内核连接",
                passed: false,
                severity: .critical,
                message: "无法连接控制接口: \(error.localizedDescription)"
            ))
            return SystemHealthStatus(
                level: .critical,
                coreReachable: false,
                coreVersion: "",
                tunEnabled: false,
                tunDevice: "",
                tunAddresses: [],
                rulePlacedTop: false,
                ruleStatusMessage: "内核不可达",
                outboundValid: false,
                outboundType: "",
                outboundDelayMs: nil,
                ipv6Disabled: true,
                dnsRespectRules: nil,
                frozenPIDCount: processController.currentFrozenPIDs().count,
                items: items,
                checkedAt: now
            )
        }

        // 2. Fetch configs, proxies, rules, providers
        let configs = try? await apiClient.getConfigs()
        let proxies = (try? await apiClient.getProxies()) ?? [:]
        let rules = (try? await apiClient.getRules()) ?? []
        var providers = (try? await apiClient.getRuleProviders()) ?? [:]

        let tunConfigEnabled = configs?.tun?.enable ?? false
        let tunDevice = configs?.tun?.device ?? ""
        let tunAddresses = configs?.tun?.inet4Address ?? []
        let tunInterfaceLive = BypassInspector.isTUNInterfaceActive(
            device: tunDevice,
            configuredCIDRs: tunAddresses
        )
        let tunEnabled = tunConfigEnabled && tunInterfaceLive
        let modeRaw = (configs?.mode ?? "rule").trimmingCharacters(in: .whitespacesAndNewlines)
        let ruleModeActive = modeRaw.isEmpty || modeRaw.lowercased() == "rule"
        let ipv6Disabled = (configs?.ipv6 ?? false) == false

        let clientName = settings.accessMode.clientDisplayName
        let tunMessage: String
        if !tunConfigEnabled {
            tunMessage = "TUN 未启用，无法拦截不走系统代理的应用"
        } else if !tunInterfaceLive {
            tunMessage = "\(clientName) VPN 已停止（TUN 接口 \(tunDevice.isEmpty ? "utun" : tunDevice) 未运行）"
        } else {
            tunMessage = "已启用 (\(tunDevice.isEmpty ? "utun" : tunDevice))"
        }

        items.append(HealthCheckItem(
            id: "tun",
            title: "TUN 全局接管",
            passed: tunEnabled,
            severity: tunEnabled ? .healthy : .critical,
            message: tunMessage
        ))
        if !tunEnabled {
            await recordDebouncedAlert(type: .tunOff, detail: tunMessage, now: now)
        }

        items.append(HealthCheckItem(
            id: "mode",
            title: "Clash 规则模式 (Rule)",
            passed: ruleModeActive,
            severity: ruleModeActive ? .healthy : .critical,
            message: ruleModeActive ? "当前为 Rule 规则模式" : "当前为 \(modeRaw) 模式，将绕过受管应用规则！请切回 Rule 模式"
        ))
        if !ruleModeActive {
            await recordDebouncedAlert(type: .ruleMissing, detail: "\(clientName) 当前处于 \(modeRaw) 模式，受管规则不生效", now: now)
        }

        // 3. Rule placement & outbound evaluation (with automatic self-heal when FlClash or Clash Verge resets config)
        let enabledApps = apps.filter(\.enabled)
        let effectiveBlockAllBeforeDelay = settings.blockAllManaged || lineDownBlocked
        let wgAppsCount = (settings.masterEnabled && !effectiveBlockAllBeforeDelay) ? enabledApps.count : 0
        let expectedMinRules = wgAppsCount + (egressProbePath != nil ? 1 : 0)
        let expectedMinBlockRules = (settings.masterEnabled && effectiveBlockAllBeforeDelay) ? enabledApps.count : 0
        let evaluated = await evaluateAndSelfHealPlacement(
            apps: apps,
            enabledApps: enabledApps,
            settings: settings,
            egressProbePath: egressProbePath,
            expectedMinRuleCount: expectedMinRules,
            effectiveBlockAll: effectiveBlockAllBeforeDelay,
            initialRules: rules,
            initialProviders: providers,
            initialProxies: proxies,
            allowVergeSelfHeal: tunEnabled && ruleModeActive
        )
        providers = evaluated.providers
        var placement = evaluated.placement

        let blockProviderName = settings.blockRuleProviderName.trimmingCharacters(in: .whitespacesAndNewlines)
        let blockProviderNeedsSync = !blockProviderName.isEmpty
            && providers[blockProviderName] != nil
            && expectedMinBlockRules > 0
            && (providers[blockProviderName]?.ruleCount ?? 0) < expectedMinBlockRules
        if blockProviderNeedsSync {
            await syncRulesToLivePaths(apps: apps, settings: settings, egressProbePath: egressProbePath)
            if let refreshed = try? await apiClient.getRuleProviders() {
                providers = refreshed
                placement = ClashAPIClient.evaluateRulePlacement(
                    rules: evaluated.rules,
                    providers: providers,
                    proxies: evaluated.proxies,
                    settings: settings,
                    expectedMinRuleCount: expectedMinRules
                )
            }
        }
        let ruleOK = placement.providerExists && placement.providerBehaviorValid && placement.providerHasExpectedRules && placement.ruleExists && placement.isTopPlaced && placement.targetMatchesWireGuard
        items.append(HealthCheckItem(
            id: "rule",
            title: "置顶规则与规则集",
            passed: ruleOK,
            severity: ruleOK ? .healthy : .critical,
            message: ruleOK ? "\(placement.summary)（已加载 \(placement.providerRuleCount) 条规则）" : placement.summary
        ))
        if !ruleOK {
            await recordDebouncedAlert(type: .ruleMissing, detail: placement.summary, now: now)
        }

        items.append(HealthCheckItem(
            id: "outbound",
            title: "WireGuard 强制出站",
            passed: placement.outboundIsDirectLeaf,
            severity: placement.outboundIsDirectLeaf ? .healthy : .critical,
            message: placement.outboundIsDirectLeaf
                ? "出站「\(settings.wgOutboundName)」(\(placement.outboundType)) 为直连叶节点，无回退"
                : (settings.wgOutboundName.isEmpty ? "未选择 WireGuard 出站" : "出站「\(settings.wgOutboundName)」类型异常 (\(placement.outboundType))")
        ))
        if !settings.wgOutboundName.isEmpty && !placement.outboundIsDirectLeaf {
            await recordDebouncedAlert(
                type: .outboundFallback,
                detail: "出站「\(settings.wgOutboundName)」类型为 \(placement.outboundType)，可能发生回退",
                now: now
            )
        }

        // 4. IPv6 check
        items.append(HealthCheckItem(
            id: "ipv6",
            title: "IPv6 防泄漏",
            passed: ipv6Disabled,
            severity: ipv6Disabled ? .healthy : .warning,
            message: ipv6Disabled ? "Clash 已关闭 IPv6" : "Clash 开启了 IPv6，若 WireGuard 服务端不支持 IPv6 可能导致泄漏"
        ))
        if !ipv6Disabled {
            await recordDebouncedAlert(type: .ipv6Enabled, detail: "Clash 配置中 ipv6 为开启状态", now: now)
        }

        // 5. DNS respect-rules check (from config discovery)
        let discovered = ClashConfigDiscovery.discover(preferredMode: settings.accessMode)
        let respectRules = discovered?.dnsRespectRules
        if let respectRules {
            items.append(HealthCheckItem(
                id: "dns",
                title: "DNS 遵循规则 (respect-rules)",
                passed: respectRules,
                severity: respectRules ? .healthy : .warning,
                message: respectRules ? "dns.respect-rules 已开启" : "当前配置 dns.respect-rules 为 false，建议在覆写中开启以避免本地 DNS 泄漏"
            ))
            if !respectRules {
                await recordDebouncedAlert(type: .dnsLeakRisk, detail: "Clash 配置 dns.respect-rules 为 false", now: now)
            }
        }

        // 6. Optional WireGuard outbound latency test (every 30s or when forced, only while VPN & rules are healthy)
        let canProbeDelay = !settings.wgOutboundName.isEmpty
            && tunEnabled
            && ruleModeActive
            && placement.isFullyValid
            && placement.outboundIsDirectLeaf
        if !canProbeDelay {
            consecutiveDelayFailures = 0
        } else if isReloadingConfig || now < delayProbeSuppressedUntil {
            // Mihomo parks the REST controller while `PUT /configs` is applied, answering concurrent delay
            // tests with HTTP 504. Skipping the probe here keeps a healthy line from being counted as down.
        } else if forceDelayCheck || now.timeIntervalSince(lastDelayCheckAt) >= 30 {
            lastDelayCheckAt = now
            var delay = try? await apiClient.testProxyDelay(
                name: settings.wgOutboundName,
                testURL: "https://www.gstatic.com/generate_204",
                timeoutMs: Self.delayProbeTimeoutMs
            )
            if (delay ?? 0) <= 0, !isReloadingConfig {
                delay = try? await apiClient.testProxyDelay(
                    name: settings.wgOutboundName,
                    testURL: "http://cp.cloudflare.com/generate_204",
                    timeoutMs: Self.delayProbeTimeoutMs
                )
            }
            if isReloadingConfig {
                // A reload began while this probe was in flight; its result says nothing about the line.
                lastDelayMs = nil
            } else {
                lastDelayMs = delay
                if (delay ?? 0) > 0 {
                    consecutiveDelayFailures = 0
                } else {
                    consecutiveDelayFailures += 1
                }
            }
        }
        if !settings.wgOutboundName.isEmpty {
            let alive = (lastDelayMs ?? 0) > 0
            // A delay probe fails transiently whenever Clash Verge reloads its core or the WireGuard tunnel
            // re-handshakes — which is exactly what happens while the user toggles the VPN. Since the outbound
            // is a plain WireGuard leaf (no fallback to DIRECT), a failed probe cannot cause a leak: traffic
            // still goes out that tunnel or times out, never direct. So a run of failed probes must not cut
            // every managed app. Only a structurally unsafe outbound (a policy group that could fall back to
            // DIRECT) is a real leak risk worth blocking for.
            let shouldAutoBlock = settings.masterEnabled && tunEnabled && !placement.outboundIsDirectLeaf
            if shouldAutoBlock != lineDownBlocked {
                let wasLineDownBlocked = lineDownBlocked
                lineDownBlocked = shouldAutoBlock
                await syncRulesToLivePaths(apps: apps, settings: settings, egressProbePath: egressProbePath)
                if !enabledApps.isEmpty {
                    let closed = (try? await apiClient.closeConnections { conn in
                        guard let path = conn.metadata.processPath, !path.isEmpty else { return false }
                        return AppPathMatcher.match(processPath: path, apps: enabledApps) != nil
                    }) ?? 0
                    if shouldAutoBlock && !wasLineDownBlocked {
                        await recordDebouncedAlert(
                            type: .outboundFallback,
                            detail: "出站「\(settings.wgOutboundName)」不是直连线路（\(placement.outboundType)，可能回退到其它策略），已自动对所有受管应用断网 (REJECT) 并断开 \(closed) 条连接",
                            now: now
                        )
                    }
                }
            }
            items.append(HealthCheckItem(
                id: "wg_delay",
                title: "WireGuard 线路连通性",
                passed: alive && !lineDownBlocked,
                severity: (alive && !lineDownBlocked) ? .healthy : .warning,
                message: alive
                    ? "延迟 \(lastDelayMs ?? 0) ms"
                    : (lineDownBlocked
                        ? "出站不是直连线路（\(placement.outboundType)），已断网 (REJECT)"
                        : "测速超时（应用仍走该线路，不会回退本地；若持续请检查节点）")
            ))
        }

        lastRuleValid = placement.isFullyValid
        if tunEnabled && ruleModeActive && placement.isFullyValid {
            armed = true
        }

        let level: SystemHealthLevel
        if !tunEnabled || !ruleModeActive || !placement.isFullyValid || !placement.outboundIsDirectLeaf {
            level = .critical
        } else if !ipv6Disabled || (respectRules == false) || (lastDelayMs == nil && !settings.wgOutboundName.isEmpty) {
            level = .warning
        } else {
            level = .healthy
        }

        return SystemHealthStatus(
            level: level,
            coreReachable: true,
            coreVersion: version.version,
            tunEnabled: tunEnabled,
            tunDevice: tunDevice,
            tunAddresses: tunAddresses,
            rulePlacedTop: placement.isTopPlaced && placement.targetMatchesWireGuard,
            ruleStatusMessage: placement.summary,
            outboundValid: placement.outboundIsDirectLeaf,
            outboundType: placement.outboundType,
            outboundDelayMs: lastDelayMs,
            ipv6Disabled: ipv6Disabled,
            dnsRespectRules: respectRules,
            frozenPIDCount: processController.currentFrozenPIDs().count,
            items: items,
            checkedAt: now
        )
    }

    private func evaluateAndSelfHealPlacement(
        apps: [ManagedApp],
        enabledApps: [ManagedApp],
        settings: AppSettings,
        egressProbePath: String?,
        expectedMinRuleCount: Int,
        effectiveBlockAll: Bool,
        initialRules: [ClashRuleInfo],
        initialProviders: [String: ClashRuleProviderInfo],
        initialProxies: [String: ClashProxyInfo],
        allowVergeSelfHeal: Bool = true
    ) async -> (
        rules: [ClashRuleInfo],
        providers: [String: ClashRuleProviderInfo],
        proxies: [String: ClashProxyInfo],
        placement: RulePlacementEvaluation
    ) {
        var rules = initialRules
        var providers = initialProviders
        var proxies = initialProxies
        var placement = ClashAPIClient.evaluateRulePlacement(
            rules: rules,
            providers: providers,
            proxies: proxies,
            settings: settings,
            expectedMinRuleCount: expectedMinRuleCount
        )

        if placement.providerExists && !placement.providerHasExpectedRules {
            await syncRulesToLivePaths(apps: apps, settings: settings, egressProbePath: egressProbePath)
            if let refreshed = try? await apiClient.getRuleProviders() {
                providers = refreshed
                placement = ClashAPIClient.evaluateRulePlacement(
                    rules: rules,
                    providers: providers,
                    proxies: proxies,
                    settings: settings,
                    expectedMinRuleCount: expectedMinRuleCount
                )
            }
        }

        if settings.accessMode == .vergeController,
           allowVergeSelfHeal,
           !placement.isFullyValid,
           placement.outboundIsDirectLeaf,
           ClashVergeConfigPatcher.hasInstalledClashVergeIntegration(),
           Date().timeIntervalSince(lastVergeAutoRepairAt) >= 15 {
            lastVergeAutoRepairAt = Date()
            await performConfigReload {
                try await ClashVergeConfigPatcher.syncRulesToClashVerge(
                    apps: apps,
                    settings: settings,
                    egressProbePath: egressProbePath,
                    apiClient: self.apiClient,
                    blockAllOverride: effectiveBlockAll,
                    allowMissingProviderReload: true
                )
            }
            if let refreshedRules = try? await apiClient.getRules(),
               let refreshedProviders = try? await apiClient.getRuleProviders(),
               let refreshedProxies = try? await apiClient.getProxies() {
                rules = refreshedRules
                providers = refreshedProviders
                proxies = refreshedProxies
                placement = ClashAPIClient.evaluateRulePlacement(
                    rules: rules,
                    providers: providers,
                    proxies: proxies,
                    settings: settings,
                    expectedMinRuleCount: expectedMinRuleCount
                )
                if placement.isFullyValid && !enabledApps.isEmpty {
                    _ = try? await apiClient.closeConnections { conn in
                        guard let path = conn.metadata.processPath, !path.isEmpty else { return false }
                        return AppPathMatcher.match(processPath: path, apps: enabledApps) != nil
                    }
                }
            }
        }

        return (rules, providers, proxies, placement)
    }

    private func syncRulesToLivePaths(apps: [ManagedApp], settings: AppSettings, egressProbePath: String?) async {
        let effectiveBlockAll = settings.blockAllManaged || lineDownBlocked
        let yaml = RuleGenerator.generateYAML(
            apps: apps,
            masterEnabled: settings.masterEnabled,
            blockAllManaged: effectiveBlockAll,
            egressProbePath: egressProbePath
        )
        var extraPaths: [String] = []
        if let livePath = ClashConfigDiscovery.liveRuleProviderPath(
            providerName: settings.ruleProviderName,
            preferredMode: settings.accessMode
        ) {
            extraPaths.append(livePath)
        }
        try? RuleGenerator.writeAtomicallyToAllTargets(
            yaml: yaml,
            primaryPath: settings.ruleProviderPath,
            additionalPaths: extraPaths
        )

        let blockProviderName = settings.blockRuleProviderName.trimmingCharacters(in: .whitespacesAndNewlines)
        if !blockProviderName.isEmpty {
            let blockYAML = RuleGenerator.generateBlockYAML(
                apps: apps,
                masterEnabled: settings.masterEnabled,
                blockAllManaged: effectiveBlockAll
            )
            var blockExtraPaths: [String] = []
            if let liveBlockPath = ClashConfigDiscovery.liveRuleProviderPath(
                providerName: blockProviderName,
                preferredMode: settings.accessMode
            ) {
                blockExtraPaths.append(liveBlockPath)
            }
            try? RuleGenerator.writeAtomicallyToAllTargets(
                yaml: blockYAML,
                primaryPath: settings.blockRuleProviderPath,
                additionalPaths: blockExtraPaths
            )
        }

        if settings.accessMode == .vergeController {
            await performConfigReload {
                try await ClashVergeConfigPatcher.syncRulesToClashVerge(
                    apps: apps,
                    settings: settings,
                    egressProbePath: egressProbePath,
                    apiClient: self.apiClient,
                    blockAllOverride: effectiveBlockAll
                )
            }
            return
        }

        try? await apiClient.refreshRuleProvider(name: settings.ruleProviderName)
        if !blockProviderName.isEmpty {
            try? await apiClient.refreshRuleProvider(name: blockProviderName)
        }
    }

    private func syncBlockOnlyRulesIfReachable(apps: [ManagedApp], settings: AppSettings) async {
        let blockProviderName = settings.blockRuleProviderName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !blockProviderName.isEmpty else { return }
        let blockYAML = RuleGenerator.generateBlockYAML(
            apps: apps,
            masterEnabled: settings.masterEnabled,
            blockAllManaged: true
        )
        var blockExtraPaths: [String] = []
        if let liveBlockPath = ClashConfigDiscovery.liveRuleProviderPath(
            providerName: blockProviderName,
            preferredMode: settings.accessMode
        ) {
            blockExtraPaths.append(liveBlockPath)
        }
        try? RuleGenerator.writeAtomicallyToAllTargets(
            yaml: blockYAML,
            primaryPath: settings.blockRuleProviderPath,
            additionalPaths: blockExtraPaths
        )

        if settings.accessMode == .vergeController {
            await performConfigReload {
                try await ClashVergeConfigPatcher.syncRulesToClashVerge(
                    apps: apps,
                    settings: settings,
                    egressProbePath: nil,
                    apiClient: self.apiClient,
                    blockAllOverride: true
                )
            }
            return
        }

        try? await apiClient.refreshRuleProvider(name: blockProviderName)
    }

    /// Runs `body` with the reload window marked, and suppresses delay probes briefly afterwards: Mihomo parks
    /// the REST controller for the duration of `PUT /configs`, so any concurrent delay test returns HTTP 504.
    private func performConfigReload(_ body: @Sendable () async throws -> Void) async {
        beginConfigReload()
        defer { endConfigReload() }
        try? await body()
    }

    /// Marks the start of a config reload on this actor, including reloads driven from outside it (the app
    /// layer syncing rules after the user toggles an app). Call `endConfigReload` when it has finished.
    public func beginConfigReload() {
        activeConfigReloads += 1
    }

    public func endConfigReload() {
        activeConfigReloads = max(0, activeConfigReloads - 1)
        if activeConfigReloads == 0 {
            delayProbeSuppressedUntil = Date().addingTimeInterval(Self.delayProbeCooldown)
        }
    }

    /// True while a config reload is in flight or within its short cooldown afterwards. During this window
    /// Mihomo's controller is parked, so a delay test reports the line as down regardless of its real state,
    /// and connections opened under the previous rule set are still draining.
    public func isConfigTransitionInProgress() -> Bool {
        isReloadingConfig || Date() < delayProbeSuppressedUntil
    }

    /// True when a delay test would be misleading: see `isConfigTransitionInProgress`.
    public func isDelayProbeUnreliable() -> Bool {
        isConfigTransitionInProgress()
    }

    private func recordDebouncedAlert(type: AlertType, detail: String, now: Date) async {
        if let last = lastRecordedAlertAt[type], now.timeIntervalSince(last) < 300 {
            return
        }
        lastRecordedAlertAt[type] = now
        try? await database.insertAlert(AlertRecord(ts: now, appID: nil, type: type, detail: detail))
    }
}
