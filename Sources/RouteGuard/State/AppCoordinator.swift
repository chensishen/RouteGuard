import AppKit
import Foundation
import Network
import Observation
import RouteGuardCore
import ServiceManagement
import UserNotifications

@MainActor
@Observable
public final class AppCoordinator {
    public var apps: [ManagedApp] = []
    public var settings: AppSettings = AppSettings()
    public var apiSecret: String = ""
    public var health: SystemHealthStatus = .initial
    public var isProtectionLost: Bool = false
    public var protectionLostType: AlertType?
    public var protectionLostReason: String?
    public var isLineDownBlocked: Bool = false

    public var liveStates: [String: AppLiveState] = [:]
    public var liveConnectionsByApp: [String: [LiveConnectionSummary]] = [:]
    public var todaySummaries: [String: AppTrafficSummary] = [:]
    public var selectedRangeSummaries: [String: AppTrafficSummary] = [:]
    public var selectedRangeSeries: [TrafficPoint] = []
    public var selectedRangeTopHosts: [AggregatedHostStat] = []
    public var statsTimeRange: TimeRange = .today

    public var alerts: [AlertRecord] = []
    public var availableProxies: [ClashProxyInfo] = []
    public var lastEgressProbe: EgressProbeResult?
    public var bypassSuspects: [BypassSuspect] = []
    public var isRunningEgressProbe: Bool = false
    public var isRunningBypassScan: Bool = false
    public var isRepairingFlClash: Bool = false
    public var guardianStatus: GuardianStatus?
    public var isGuardianInstalled: Bool = false
    public var isGuardianUpdateNeeded: Bool = false
    public var isInstallingGuardian: Bool = false
    public var lastActionMessage: String?
    public var lastErrorMessage: String?
    public var discoveredConfigInfo: DiscoveredClashConfig?
    public let bundleEnvironment = AppBundleEnvironment.current

    public var isGuardianProtectingOfflineApps: Bool {
        guardianStatus?.isProtectingOfflineApps == true
    }

    private let database: DatabaseManager
    private let secretStore: SecretStore
    private let apiClient: ClashAPIClient
    private let guardianClient: GuardianIPCClient
    private let embeddedGuardian: EmbeddedGuardianController
    private let processMonitor: CoreProcessMonitor
    private let processController: ProcessController
    private let watchdog: WatchdogService
    private let trafficCollector: TrafficCollector

    private var trafficTask: Task<Void, Never>?
    private var watchdogTask: Task<Void, Never>?
    private var protectionTask: Task<Void, Never>?
    private var bypassTask: Task<Void, Never>?
    private var pathMonitor: NWPathMonitor?
    private var launchObserver: NSObjectProtocol?
    private var hasStarted = false
    private var hasRequestedNotificationAuth = false
    private var cachedEgressProbePath: String?
    private var isEvaluatingProtection = false
    private var isSyncingRules = false
    private var suppressOffRouteAlertsUntil: Date = .distantPast
    private var reportedBypassIDs: Set<String> = []
    private var lastBypassAlertAt: [String: Date] = [:]
    private var iconCache: [String: NSImage] = [:]
    private var lastSummaryRefreshAt: Date = .distantPast
    private var lastActiveConnectionTotal: Int = -1
    private var lastSyncedGuardianPID: Int32?
    private var consecutiveGuardianIPCFailures: Int = 0
    private var lastControllerRediscoveryAt: Date = .distantPast

    public init() {
        do {
            self.database = try DatabaseManager()
        } catch {
            // Fallback to in-memory DB if disk path fails so UI can still render error state
            self.database = try! DatabaseManager(path: ":memory:")
            self.lastErrorMessage = "初始化本地数据库失败: \(error.localizedDescription)"
        }
        self.secretStore = KeychainSecretStore()
        self.apiClient = ClashAPIClient()
        self.guardianClient = GuardianIPCClient()
        self.embeddedGuardian = EmbeddedGuardianController()
        self.processMonitor = CoreProcessMonitor()
        self.processController = ProcessController()
        self.watchdog = WatchdogService(
            apiClient: apiClient,
            database: database,
            processMonitor: processMonitor,
            processController: processController
        )
        self.trafficCollector = TrafficCollector(apiClient: apiClient, database: database)
    }

    public func startIfNeeded() async {
        guard !hasStarted else { return }
        hasStarted = true

        await loadInitialState()
        installAppLaunchObserver()
        installCoreExitMonitor()

        // Ensure rule file exists on disk right away
        _ = try? writeRuleFile()
        await startEmbeddedGuardianIfReady()
        await syncGuardianConfig()

        // Compact >90-day hourly buckets once on launch
        _ = try? await database.compactOldHourlyBuckets(retentionDays: 90)

        await refreshWatchdog(forceDelayCheck: true)
        await evaluateProtectionNow()
        await refreshStatisticsData()

        installPathMonitor()
        startBackgroundLoops()
    }

    public func stopForTermination() {
        trafficTask?.cancel()
        watchdogTask?.cancel()
        protectionTask?.cancel()
        bypassTask?.cancel()
        pathMonitor?.cancel()
        pathMonitor = nil
        processMonitor.stopAll()
        if let launchObserver {
            NSWorkspace.shared.notificationCenter.removeObserver(launchObserver)
        }
        embeddedGuardian.stop()
        _ = processController.resumeAllFrozen()
    }

    private func loadInitialState() async {
        do {
            self.apps = try await database.fetchApps()
            var loadedSettings = try await database.loadSettings()
            let discovered = ClashConfigDiscovery.discover(preferredMode: loadedSettings.accessMode)
            self.discoveredConfigInfo = discovered

            // In FlClash / Verge controller modes, prefer the live local config secret directly
            // to stay in sync with client rotations and avoid macOS Keychain ACL prompts across local ad-hoc rebuilds.
            let loadedSecret: String
            if (loadedSettings.accessMode == .flClashController || loadedSettings.accessMode == .vergeController),
               let discovered, discovered.accessMode == loadedSettings.accessMode, !discovered.secret.isEmpty {
                loadedSecret = discovered.secret
            } else {
                loadedSecret = (try? secretStore.getSecret()) ?? ""
            }

            // Ensure ruleProviderPath / blockRuleProviderPath stay inside the active client's SAFE_PATHS
            if loadedSettings.accessMode == .flClashController,
               FileManager.default.fileExists(atPath: AppSettings.flClashSupportDir().path) {
                let safePath = FlClashConfigPatcher.safeRuleProviderPath(for: loadedSettings)
                let safeBlockPath = FlClashConfigPatcher.safeBlockRuleProviderPath(for: loadedSettings)
                var changed = false
                if safePath != loadedSettings.ruleProviderPath {
                    loadedSettings.ruleProviderPath = safePath
                    changed = true
                }
                if safeBlockPath != loadedSettings.blockRuleProviderPath {
                    loadedSettings.blockRuleProviderPath = safeBlockPath
                    changed = true
                }
                if changed {
                    try? await database.saveSettings(loadedSettings)
                }
            } else if loadedSettings.accessMode == .vergeController,
                      FileManager.default.fileExists(atPath: AppSettings.clashVergeSupportDir().path) {
                let safePath = ClashVergeConfigPatcher.safeRuleProviderPath(for: loadedSettings)
                let safeBlockPath = ClashVergeConfigPatcher.safeBlockRuleProviderPath(for: loadedSettings)
                var changed = false
                if safePath != loadedSettings.ruleProviderPath {
                    loadedSettings.ruleProviderPath = safePath
                    changed = true
                }
                if safeBlockPath != loadedSettings.blockRuleProviderPath {
                    loadedSettings.blockRuleProviderPath = safeBlockPath
                    changed = true
                }
                if changed {
                    try? await database.saveSettings(loadedSettings)
                }
            }

            // First-run convenience: auto-fill discovered controller URL if onboarding not completed
            if !loadedSettings.onboardingCompleted, let discovered {
                loadedSettings.accessMode = discovered.accessMode
                loadedSettings.clashAPIURL = discovered.controllerURL
                try? await database.saveSettings(loadedSettings)
            }

            // One-time migration from legacy force-quit default to non-closing Guardian network-block mode
            let migrationKey = "routeguard.migratedDefaultBlockNetworkV1"
            if !UserDefaults.standard.bool(forKey: migrationKey) {
                if loadedSettings.onCoreDown == .quit {
                    loadedSettings.onCoreDown = .blockNetwork
                    try? await database.saveSettings(loadedSettings)
                }
                UserDefaults.standard.set(true, forKey: migrationKey)
            }

            self.settings = loadedSettings
            self.apiSecret = loadedSecret
            self.isGuardianInstalled = GuardianInstaller.hasRunnableAuthorizedHelper()
            self.isGuardianUpdateNeeded = GuardianInstaller.needsHelperUpdate()
            await apiClient.updateCredentials(baseURLString: loadedSettings.clashAPIURL, secret: loadedSecret)

            if loadedSettings.accessMode == .vergeController || loadedSettings.accessMode == .flClashController {
                if (try? await apiClient.getVersion()) == nil {
                    for candidate in ClashConfigDiscovery.candidateEndpoints(forMode: loadedSettings.accessMode) {
                        let probe = ClashAPIClient(baseURLString: candidate.url, secret: candidate.secret)
                        if (try? await probe.getVersion()) != nil {
                            loadedSettings.clashAPIURL = candidate.url
                            self.settings = loadedSettings
                            self.apiSecret = candidate.secret
                            try? await database.saveSettings(loadedSettings)
                            await apiClient.updateCredentials(baseURLString: candidate.url, secret: candidate.secret)
                            break
                        }
                    }
                }
            }
            self.alerts = try await database.fetchAlerts(limit: 200)

            if let proxies = try? await apiClient.getProxies() {
                self.availableProxies = Self.sortedProxies(proxies)
                if self.settings.wgOutboundName.isEmpty,
                   let firstWG = self.availableProxies.first(where: { $0.isWireGuard }) {
                    self.settings.wgOutboundName = firstWG.name
                    try? await database.saveSettings(self.settings)
                }
            }
        } catch {
            self.lastErrorMessage = "加载配置失败: \(error.localizedDescription)"
        }
    }

    private func installCoreExitMonitor() {
        processMonitor.setExitHandler { [weak self] info in
            Task { @MainActor [weak self] in
                guard let self else { return }
                if let event = await self.watchdog.handleCoreProcessExited(
                    info: info,
                    apps: self.apps,
                    settings: self.settings,
                    guardianProtecting: self.isGuardianProtectingOfflineApps
                ) {
                    self.isProtectionLost = await self.watchdog.isProtectionLost()
                    self.protectionLostType = await self.watchdog.currentLostType()
                    self.protectionLostReason = await self.watchdog.currentLostReason()
                    self.sendNotification(title: event.title, body: event.body)
                    self.alerts = (try? await self.database.fetchAlerts(limit: 200)) ?? self.alerts
                    await self.refreshWatchdog(forceDelayCheck: false)
                }
            }
        }
        _ = processMonitor.refreshMonitors()
    }

    private func installPathMonitor() {
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] _ in
            Task { @MainActor [weak self] in
                await self?.evaluateProtectionNow()
            }
        }
        monitor.start(queue: DispatchQueue(label: "com.routeguard.path-monitor", qos: .userInitiated))
        self.pathMonitor = monitor
    }

    private func installAppLaunchObserver() {
        launchObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didLaunchApplicationNotification,
            object: nil,
            queue: .main
        ) { [weak self] note in
            guard let app = note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication,
                  let bundleURL = app.bundleURL else {
                return
            }
            let path = bundleURL.path
            Task { @MainActor [weak self] in
                guard let self else { return }
                let normalizedBundle = ManagedApp.normalizePath(path)
                if normalizedBundle == "/Applications/Clash Verge.app" || normalizedBundle == "/Applications/FlClash.app" {
                    Task { @MainActor [weak self] in
                        for delayMs in [1500, 3500] {
                            try? await Task.sleep(for: .milliseconds(delayMs))
                            guard let self else { return }
                            _ = self.processMonitor.refreshMonitors()
                            _ = await self.rediscoverReachableControllerIfNeeded(force: true)
                            await self.evaluateProtectionNow()
                            await self.refreshWatchdog(forceDelayCheck: false)
                        }
                    }
                    return
                }

                if let event = await self.watchdog.handleAppLaunched(
                    bundlePath: path,
                    apps: self.apps,
                    settings: self.settings
                ) {
                    self.sendNotification(title: event.title, body: event.body)
                    self.alerts = (try? await self.database.fetchAlerts(limit: 200)) ?? self.alerts
                    return
                }

                // Normal state: verify rules stay active when an enabled managed app starts
                if let matched = AppPathMatcher.match(processPath: path, apps: self.apps), matched.enabled, self.settings.masterEnabled {
                    _ = try? await self.syncRulesAndCloseConnections(for: matched, closeExisting: false)
                }
            }
        }
    }

    private func startBackgroundLoops() {
        trafficTask?.cancel()
        trafficTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { break }
                await self.collectTrafficOnce()
                try? await Task.sleep(for: .seconds(1))
            }
        }

        protectionTask?.cancel()
        protectionTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .milliseconds(500))
                guard let self else { break }
                await self.evaluateProtectionNow()
            }
        }

        watchdogTask?.cancel()
        watchdogTask = Task { [weak self] in
            var tick = 0
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(5))
                guard let self else { break }
                tick += 1
                await self.refreshWatchdog(forceDelayCheck: tick % 6 == 0)
                if tick % 12 == 0 {
                    await self.refreshStatisticsData()
                }
            }
        }

        bypassTask?.cancel()
        bypassTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(20))
                guard let self else { break }
                if self.settings.masterEnabled && !self.apps.filter(\.enabled).isEmpty {
                    await self.runBypassInspection(recordAlerts: true)
                }
            }
        }
    }

    private func collectTrafficOnce() async {
        do {
            var effectiveSettings = settings
            effectiveSettings.blockAllManaged = settings.blockAllManaged || isLineDownBlocked
            // Connections that were established under the previous rule set stay open for a moment after any
            // rule change, so they are not off-route leaks. Suppress alerts while rules are being synced, for a
            // short window afterwards, and whenever the watchdog is reloading the config (its own line-down
            // switch and self-heal reloads do not go through the UI sync path).
            let watchdogReloading = await watchdog.isConfigTransitionInProgress()
            let isRuleTransition = isSyncingRules
                || Date() < suppressOffRouteAlertsUntil
                || watchdogReloading
            let shouldRecordAlerts = !isRuleTransition
            let batch = try await trafficCollector.collectOnce(
                apps: apps,
                settings: effectiveSettings,
                recordOffRouteAlerts: shouldRecordAlerts
            )
            if self.liveStates != batch.liveStates {
                self.liveStates = batch.liveStates
            }
            if self.liveConnectionsByApp != batch.liveConnectionsByApp {
                self.liveConnectionsByApp = batch.liveConnectionsByApp
            }
            if !batch.newAlerts.isEmpty {
                self.alerts = (try? await database.fetchAlerts(limit: 200)) ?? self.alerts
                if let first = batch.newAlerts.first {
                    sendNotification(title: "RouteGuard 路由偏离告警", body: first.detail)
                }
            }
            let totalLiveCount = batch.liveStates.values.reduce(0) { $0 + $1.activeConnectionCount }
            let now = Date()
            if !batch.deltas.isEmpty && (now.timeIntervalSince(lastSummaryRefreshAt) >= 3 || totalLiveCount != lastActiveConnectionTotal) {
                lastSummaryRefreshAt = now
                lastActiveConnectionTotal = totalLiveCount
                self.todaySummaries = (try? await database.fetchAppTrafficSummaries(range: .today)) ?? self.todaySummaries
                if statsTimeRange == .today {
                    self.selectedRangeSummaries = self.todaySummaries
                }
            } else {
                lastActiveConnectionTotal = totalLiveCount
            }
        } catch {
            // Core unreachable is handled by watchdog
        }
    }

    public func evaluateProtectionNow() async {
        guard !isEvaluatingProtection else { return }
        isEvaluatingProtection = true
        defer { isEvaluatingProtection = false }

        if !health.coreReachable || isProtectionLost {
            _ = await rediscoverReachableControllerIfNeeded()
        }
        await refreshGuardianStatus()
        let probePath = resolvedEgressProbePath()
        let event = await watchdog.evaluateProtection(
            apps: apps,
            settings: settings,
            egressProbePath: probePath,
            guardianProtecting: isGuardianProtectingOfflineApps
        )
        self.isProtectionLost = await watchdog.isProtectionLost()
        self.protectionLostType = await watchdog.currentLostType()
        self.protectionLostReason = await watchdog.currentLostReason()
        if let live = await watchdog.liveVPNStatus() {
            if self.health.coreReachable != live.coreReachable {
                self.health.coreReachable = live.coreReachable
            }
            if self.health.tunEnabled != live.tunEnabled {
                self.health.tunEnabled = live.tunEnabled
            }
        }
        let vpnChanged = await watchdog.consumeVPNConnectivityChange()
        let newLineDown = await watchdog.isLineDownBlocked()
        let lineDownChanged = newLineDown != self.isLineDownBlocked
        self.isLineDownBlocked = newLineDown
        if lineDownChanged {
            await syncGuardianConfig()
        }

        if let event {
            sendNotification(title: event.title, body: event.body)
            self.alerts = (try? await database.fetchAlerts(limit: 200)) ?? self.alerts
            if !event.leakedSuspects.isEmpty {
                self.bypassSuspects = event.leakedSuspects
                self.lastErrorMessage = event.body
            }
            await refreshWatchdog(forceDelayCheck: false)
        } else if vpnChanged {
            await refreshWatchdog(forceDelayCheck: false)
        }
    }

    public func refreshWatchdog(forceDelayCheck: Bool) async {
        if !health.coreReachable || isProtectionLost {
            _ = await rediscoverReachableControllerIfNeeded()
        }
        let probePath = resolvedEgressProbePath()
        self.health = await watchdog.checkHealth(
            apps: apps,
            settings: settings,
            egressProbePath: probePath,
            forceDelayCheck: forceDelayCheck
        )
        self.isProtectionLost = await watchdog.isProtectionLost()
        self.protectionLostType = await watchdog.currentLostType()
        self.protectionLostReason = await watchdog.currentLostReason()
        let newLineDown = await watchdog.isLineDownBlocked()
        let lineDownChanged = newLineDown != self.isLineDownBlocked
        self.isLineDownBlocked = newLineDown
        if lineDownChanged {
            await syncGuardianConfig()
        } else {
            await refreshGuardianStatus()
        }
        self.alerts = (try? await database.fetchAlerts(limit: 200)) ?? self.alerts
    }

    public func refreshStatisticsData() async {
        do {
            self.todaySummaries = try await database.fetchAppTrafficSummaries(range: .today)
            self.selectedRangeSummaries = try await database.fetchAppTrafficSummaries(range: statsTimeRange)
            self.selectedRangeSeries = try await database.fetchTrafficSeries(appID: nil, range: statsTimeRange)
            self.selectedRangeTopHosts = try await database.fetchTopHosts(appID: nil, range: statsTimeRange, limit: 10)
        } catch {
            self.lastErrorMessage = "刷新统计数据失败: \(error.localizedDescription)"
        }
    }

    public func fetchDetailData(for appID: String, range: TimeRange) async -> (series: [TrafficPoint], hosts: [AggregatedHostStat], alerts: [AlertRecord]) {
        let series = (try? await database.fetchTrafficSeries(appID: appID, range: range)) ?? []
        let hosts = (try? await database.fetchTopHosts(appID: appID, range: range, limit: 10)) ?? []
        let appAlerts = (try? await database.fetchAlerts(appID: appID, limit: 100)) ?? []
        return (series, hosts, appAlerts)
    }

    // MARK: - App Management

    public func pickAndAddApplication() {
        let panel = NSOpenPanel()
        panel.title = "选择要管控的 macOS 应用 (.app)"
        panel.allowedContentTypes = [.applicationBundle]
        panel.allowsMultipleSelection = true
        panel.canChooseDirectories = false
        panel.directoryURL = URL(fileURLWithPath: "/Applications")

        if panel.runModal() == .OK {
            Task {
                for url in panel.urls {
                    await addApplication(at: url)
                }
            }
        }
    }

    public func addApplication(at url: URL) async {
        let normalizedPath = ManagedApp.normalizePath(url.path)
        guard !normalizedPath.isEmpty else { return }

        let selfBundlePath = Bundle.main.bundleURL.pathExtension == "app"
            ? ManagedApp.normalizePath(Bundle.main.bundleURL.standardizedFileURL.path)
            : ""
        let isSelfBundle = !selfBundlePath.isEmpty
            && (normalizedPath == selfBundlePath || normalizedPath.hasPrefix(selfBundlePath + "/"))
        if isSelfBundle || ProcessController.isProtectedSystemOrClashPath(normalizedPath) {
            lastErrorMessage = "不可添加系统目录、RouteGuard 本身或 Clash 客户端作为受管应用"
            return
        }

        if apps.contains(where: { $0.bundlePath == normalizedPath }) {
            lastActionMessage = "应用已在受管列表中: \(url.deletingPathExtension().lastPathComponent)"
            return
        }

        let bundle = Bundle(url: url)
        let displayName = (bundle?.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String)
            ?? (bundle?.object(forInfoDictionaryKey: "CFBundleName") as? String)
            ?? url.deletingPathExtension().lastPathComponent
        let bundleID = bundle?.bundleIdentifier ?? url.lastPathComponent

        let newApp = ManagedApp(
            name: displayName,
            bundleID: bundleID,
            bundlePath: normalizedPath,
            extraPaths: [],
            enabled: true
        )

        do {
            try await database.upsertApp(newApp)
            apps.append(newApp)
            let providerMissing = try await syncRulesAndCloseConnections(for: newApp, closeExisting: true)
            let clientName = settings.accessMode.clientDisplayName
            lastActionMessage = providerMissing
                ? "已保存「\(displayName)」并写入规则文件；Clash 尚未加载规则集，请点击「一键修复 \(clientName) 配置」"
                : "已添加并启用强制线路: \(displayName)"
            lastErrorMessage = nil
        } catch {
            lastErrorMessage = "添加应用失败: \(error.localizedDescription)"
        }
    }

    public func toggleAppEnabled(_ app: ManagedApp, enabled: Bool) async {
        guard let idx = apps.firstIndex(where: { $0.id == app.id }) else { return }
        var updated = apps[idx]
        updated.enabled = enabled
        updated.blockNetwork = false
        apps[idx] = updated

        do {
            try await database.upsertApp(updated)
            let providerMissing = try await syncRulesAndCloseConnections(for: updated, closeExisting: true)
            let clientName = settings.accessMode.clientDisplayName
            if providerMissing {
                lastActionMessage = "已保存并写入规则文件，但 Clash 尚未加载对应规则集，请点击「一键修复 \(clientName) 配置」"
            } else if enabled {
                if !health.coreReachable && isGuardianProtectingOfflineApps {
                    lastActionMessage = "已纳入管控：当前 VPN 未开启，「\(updated.name)」已由内置断网保护拦截，防止走本地直连"
                } else if settings.lineEnabled && !isLineDownBlocked {
                    lastActionMessage = "已纳入管控：「\(updated.name)」强制走 \(settings.wgOutboundName.isEmpty ? "指定线路" : settings.wgOutboundName)"
                } else {
                    lastActionMessage = "已纳入管控：当前线路已关闭，「\(updated.name)」已断网 (REJECT)"
                }
            } else {
                lastActionMessage = !health.coreReachable
                    ? "已关闭「\(updated.name)」管控，该应用已恢复本地直连"
                    : "已将「\(updated.name)」移出管控"
            }
            lastErrorMessage = nil
        } catch {
            lastErrorMessage = "切换开关失败: \(error.localizedDescription)"
        }
    }

    public func toggleLineEnabled(_ enabled: Bool) async {
        settings.lineEnabled = enabled
        do {
            try await database.saveSettings(settings)
            let providerMissing = try await syncRulesAndCloseConnections(for: nil, closeExisting: true)
            let lineName = settings.wgOutboundName.isEmpty ? "指定线路" : settings.wgOutboundName
            let clientName = settings.accessMode.clientDisplayName
            if providerMissing {
                lastActionMessage = "已写入规则文件，但 Clash 尚未加载对应规则集，请点击「一键修复 \(clientName) 配置」"
            } else {
                lastActionMessage = enabled
                    ? "已开启线路「\(lineName)」，所有受管应用已强制走该线路"
                    : "已关闭线路「\(lineName)」，所有受管应用已断网 (REJECT)（不冻结界面）"
            }
            lastErrorMessage = nil
        } catch {
            lastErrorMessage = "切换线路开关失败: \(error.localizedDescription)"
        }
    }

    public func toggleMasterEnabled(_ enabled: Bool) async {
        settings.masterEnabled = enabled
        do {
            try await database.saveSettings(settings)
            let providerMissing = try await syncRulesAndCloseConnections(for: nil, closeExisting: true)
            let clientName = settings.accessMode.clientDisplayName
            if providerMissing {
                lastActionMessage = "已保存总开关并写入规则文件，但 Clash 尚未加载规则集，请点击「一键修复 \(clientName) 配置」"
            } else if enabled {
                lastActionMessage = "已开启全局管控开关"
            } else {
                lastActionMessage = !health.coreReachable
                    ? "已关闭全局管控并释放断网保护，所有应用已恢复本地直连"
                    : "已暂停全局管控（所有应用恢复 Clash 默认路由）"
            }
            lastErrorMessage = nil
        } catch {
            lastErrorMessage = "切换全局开关失败: \(error.localizedDescription)"
        }
    }

    public func removeApp(_ app: ManagedApp) async {
        do {
            try await database.deleteApp(id: app.id)
            apps.removeAll { $0.id == app.id }
            let providerMissing = try await syncRulesAndCloseConnections(for: app, closeExisting: true)
            lastActionMessage = providerMissing
                ? "已移除「\(app.name)」并更新规则文件（Clash 尚未加载规则集）"
                : "已移除受管应用: \(app.name)"
            lastErrorMessage = nil
        } catch {
            lastErrorMessage = "移除应用失败: \(error.localizedDescription)"
        }
    }

    public func updateExtraPaths(for app: ManagedApp, extraPaths: [String]) async {
        guard let idx = apps.firstIndex(where: { $0.id == app.id }) else { return }
        var updated = apps[idx]
        updated.extraPaths = extraPaths.map(ManagedApp.normalizePath).filter { !$0.isEmpty }
        apps[idx] = updated

        do {
            try await database.upsertApp(updated)
            let providerMissing = try await syncRulesAndCloseConnections(for: updated, closeExisting: true)
            let clientName = settings.accessMode.clientDisplayName
            lastActionMessage = providerMissing
                ? "已更新「\(updated.name)」额外路径；Clash 尚未加载规则集，请点击「一键修复 \(clientName) 配置」"
                : "已更新「\(updated.name)」的额外进程路径并热更新规则"
            lastErrorMessage = nil
        } catch {
            lastErrorMessage = "更新额外路径失败: \(error.localizedDescription)"
        }
    }

    public func closeActiveConnections(for app: ManagedApp) async {
        do {
            let count = try await apiClient.closeConnections { conn in
                guard let path = conn.metadata.processPath else { return false }
                return AppPathMatcher.matches(processPath: path, app: app)
            }
            lastActionMessage = "已断开「\(app.name)」的 \(count) 条活跃连接"
            await collectTrafficOnce()
        } catch {
            lastErrorMessage = "断开连接失败: \(error.localizedDescription)"
        }
    }

    // MARK: - Rule Sync & Settings

    @discardableResult
    public func writeRuleFile() throws -> String {
        let probePath = resolvedEgressProbePath()
        let effectiveBlockAll = settings.blockAllManaged || isLineDownBlocked
        let yaml = RuleGenerator.generateYAML(
            apps: apps,
            masterEnabled: settings.masterEnabled,
            blockAllManaged: effectiveBlockAll,
            egressProbePath: probePath
        )
        var additionalPaths: [String] = []
        if let livePath = ClashConfigDiscovery.liveRuleProviderPath(
            providerName: settings.ruleProviderName,
            preferredMode: settings.accessMode
        ) {
            additionalPaths.append(livePath)
        }
        try RuleGenerator.writeAtomicallyToAllTargets(
            yaml: yaml,
            primaryPath: settings.ruleProviderPath,
            additionalPaths: additionalPaths
        )

        let blockProviderName = settings.blockRuleProviderName.trimmingCharacters(in: .whitespacesAndNewlines)
        if !blockProviderName.isEmpty {
            let blockYAML = RuleGenerator.generateBlockYAML(
                apps: apps,
                masterEnabled: settings.masterEnabled,
                blockAllManaged: effectiveBlockAll
            )
            var blockAdditionalPaths: [String] = []
            if let liveBlockPath = ClashConfigDiscovery.liveRuleProviderPath(
                providerName: blockProviderName,
                preferredMode: settings.accessMode
            ) {
                blockAdditionalPaths.append(liveBlockPath)
            }
            try RuleGenerator.writeAtomicallyToAllTargets(
                yaml: blockYAML,
                primaryPath: settings.blockRuleProviderPath,
                additionalPaths: blockAdditionalPaths
            )
        }
        return yaml
    }

    /// Reloads Clash Verge's config and tells the watchdog that a reload is in flight: Mihomo parks its
    /// controller during `PUT /configs`, so a delay probe issued meanwhile would report the line as down.
    /// Returns whether the provider is still missing from the running core.
    @discardableResult
    private func reloadClashVergeConfig(
        apps: [ManagedApp]? = nil,
        blockAllOverride: Bool? = nil,
        allowMissingProviderReload: Bool = false
    ) async throws -> Bool {
        await watchdog.beginConfigReload()
        do {
            let providerMissing = try await ClashVergeConfigPatcher.syncRulesToClashVerge(
                apps: apps ?? self.apps,
                settings: settings,
                egressProbePath: resolvedEgressProbePath(),
                apiClient: apiClient,
                blockAllOverride: blockAllOverride ?? (settings.blockAllManaged || isLineDownBlocked),
                allowMissingProviderReload: allowMissingProviderReload
            )
            await watchdog.endConfigReload()
            return providerMissing
        } catch {
            await watchdog.endConfigReload()
            throw error
        }
    }

    public func syncRulesAndRefresh() async {
        do {
            try writeRuleFile()
            let clientName = settings.accessMode.clientDisplayName
            if settings.accessMode == .vergeController {
                let providerMissing = try await reloadClashVergeConfig()
                await syncGuardianConfig()
                await refreshWatchdog(forceDelayCheck: false)
                lastActionMessage = providerMissing
                    ? "已写入规则文件，但 \(clientName) 尚未加载规则集 '\(settings.ruleProviderName)'，请点击「一键修复 \(clientName) 配置」"
                    : "规则集已同步并通知 \(clientName) 热更新"
                lastErrorMessage = nil
                return
            }

            do {
                try await apiClient.refreshRuleProvider(name: settings.ruleProviderName)
                let blockProviderName = settings.blockRuleProviderName.trimmingCharacters(in: .whitespacesAndNewlines)
                if !blockProviderName.isEmpty {
                    try? await apiClient.refreshRuleProvider(name: blockProviderName)
                }
                await syncGuardianConfig()
                await refreshWatchdog(forceDelayCheck: false)
                lastActionMessage = "规则集已写入并通知 Clash 热更新"
                lastErrorMessage = nil
            } catch ClashAPIError.httpStatus(404, _) {
                await syncGuardianConfig()
                await refreshWatchdog(forceDelayCheck: false)
                lastActionMessage = "已写入规则文件，但 Clash 尚未加载规则集 '\(settings.ruleProviderName)'，请点击「一键修复 \(clientName) 配置」"
                lastErrorMessage = nil
            }
        } catch {
            await syncGuardianConfig()
            lastErrorMessage = "刷新规则集失败: \(error.localizedDescription)"
        }
    }

    @discardableResult
    private func syncRulesAndCloseConnections(for app: ManagedApp?, closeExisting: Bool) async throws -> Bool {
        isSyncingRules = true
        defer {
            isSyncingRules = false
            suppressOffRouteAlertsUntil = Date().addingTimeInterval(2.5)
        }
        try writeRuleFile()
        var providerMissing = false
        var clashSyncError: Error?

        if settings.accessMode == .vergeController {
            do {
                providerMissing = try await reloadClashVergeConfig()
            } catch {
                clashSyncError = error
            }
        } else {
            do {
                try await apiClient.refreshRuleProvider(name: settings.ruleProviderName)
            } catch ClashAPIError.httpStatus(404, _) {
                providerMissing = true
            } catch {
                clashSyncError = error
            }

            if clashSyncError == nil {
                let blockProviderName = settings.blockRuleProviderName.trimmingCharacters(in: .whitespacesAndNewlines)
                if !blockProviderName.isEmpty {
                    do {
                        try await apiClient.refreshRuleProvider(name: blockProviderName)
                    } catch ClashAPIError.httpStatus(404, _) {
                        let needsBlockProvider = settings.blockAllManaged || apps.contains(where: \.blockNetwork)
                        if needsBlockProvider {
                            providerMissing = true
                        }
                    } catch {
                        // Non-fatal if block provider refresh failed after main provider succeeded
                    }
                }
            }
        }

        if closeExisting && clashSyncError == nil {
            if let app {
                _ = try? await apiClient.closeConnections { conn in
                    guard let path = conn.metadata.processPath else { return false }
                    return AppPathMatcher.matches(processPath: path, app: app)
                }
            } else {
                let allApps = apps
                _ = try? await apiClient.closeConnections { conn in
                    guard let path = conn.metadata.processPath else { return false }
                    return AppPathMatcher.match(processPath: path, apps: allApps) != nil
                }
            }
        }
        await syncGuardianConfig()
        await evaluateProtectionNow()
        await refreshWatchdog(forceDelayCheck: false)
        let handledOffline = !settings.masterEnabled
            || apps.filter(\.enabled).isEmpty
            || (app?.enabled == false)
            || isGuardianProtectingOfflineApps
            || !health.coreReachable
        if let clashSyncError, !handledOffline {
            throw clashSyncError
        }
        return providerMissing
    }

    public func repairClashConfig() async {
        guard !isRepairingFlClash else { return }
        isRepairingFlClash = true
        isSyncingRules = true
        defer {
            isRepairingFlClash = false
            isSyncingRules = false
            suppressOffRouteAlertsUntil = Date().addingTimeInterval(2.5)
        }

        let clientName = settings.accessMode.clientDisplayName
        do {
            let probePath = resolvedEgressProbePath()
            let report: FlClashRepairReport
            switch settings.accessMode {
            case .vergeController:
                report = try await ClashVergeConfigPatcher.applyOneClickRepair(
                    apps: apps,
                    settings: settings,
                    egressProbePath: probePath,
                    apiClient: apiClient
                )
            case .flClashController, .standaloneCore:
                report = try await FlClashConfigPatcher.applyOneClickRepair(
                    apps: apps,
                    settings: settings,
                    egressProbePath: probePath,
                    apiClient: apiClient
                )
            }
            var settingsChanged = false
            if !settings.onboardingCompleted {
                settings.onboardingCompleted = true
                settingsChanged = true
            }
            if !report.effectiveRuleProviderPath.isEmpty && report.effectiveRuleProviderPath != settings.ruleProviderPath {
                settings.ruleProviderPath = report.effectiveRuleProviderPath
                settingsChanged = true
            }
            if !report.effectiveBlockRuleProviderPath.isEmpty && report.effectiveBlockRuleProviderPath != settings.blockRuleProviderPath {
                settings.blockRuleProviderPath = report.effectiveBlockRuleProviderPath
                settingsChanged = true
            }
            if settingsChanged {
                try? await database.saveSettings(settings)
            }
            // Disconnect existing connections of enabled managed apps so they immediately re-route via WireGuard
            let enabledApps = apps.filter(\.enabled)
            if settings.masterEnabled && !enabledApps.isEmpty {
                _ = try? await apiClient.closeConnections { conn in
                    guard let path = conn.metadata.processPath else { return false }
                    return AppPathMatcher.match(processPath: path, apps: enabledApps) != nil
                }
            }
            await syncGuardianConfig()
            await evaluateProtectionNow()
            await refreshWatchdog(forceDelayCheck: true)
            let countLabel = report.providerRuleCount.map { "（规则条数 \($0)）" } ?? ""
            lastActionMessage = "已一键修复并重载 \(clientName) 配置\(countLabel)，原文件已备份为 .routeguard.bak"
            lastErrorMessage = nil
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    public func setExpectedEgressIP(_ ip: String) async {
        var updated = settings
        updated.expectedEgressIP = ip.trimmingCharacters(in: .whitespacesAndNewlines)
        await saveSettings(updated, secret: apiSecret)
        lastActionMessage = "已将预期出口 IP 设为 \(updated.expectedEgressIP)"
    }

    public func saveSettings(_ updated: AppSettings, secret: String) async {
        do {
            _ = try ClashAPIClient.validateLoopbackURL(updated.clashAPIURL)

            // Skip touching Keychain when the secret is empty or already stored in FlClash / Clash Verge's local config.
            let skipKeychainWrite: Bool = {
                if secret.isEmpty { return true }
                if updated.accessMode == .flClashController || updated.accessMode == .vergeController,
                   let discovered = ClashConfigDiscovery.discover(preferredMode: updated.accessMode),
                   discovered.accessMode == updated.accessMode,
                   discovered.secret == secret {
                    return true
                }
                return false
            }()
            if !skipKeychainWrite {
                do {
                    try secretStore.setSecret(secret)
                } catch SecretStoreError.keychainFailure(errSecInteractionNotAllowed) {
                    // Do not block saving settings if Keychain denies silent write on ad-hoc rebuilds.
                }
            }

            self.apiSecret = secret
            let launchAtLoginChanged = updated.launchAtLogin != self.settings.launchAtLogin
            self.settings = updated
            try await database.saveSettings(updated)
            await apiClient.updateCredentials(baseURLString: updated.clashAPIURL, secret: secret)

            if launchAtLoginChanged {
                applyLaunchAtLogin(enabled: updated.launchAtLogin)
            }

            try writeRuleFile()
            if updated.onCoreDown == .blockNetwork && updated.masterEnabled {
                await startEmbeddedGuardianIfReady()
                await syncGuardianConfig()
            } else {
                var pausedCfg = currentGuardianConfig()
                pausedCfg.masterEnabled = false
                _ = try? await guardianClient.syncConfig(pausedCfg)
                embeddedGuardian.stop()
                self.guardianStatus = nil
            }
            if let proxies = try? await apiClient.getProxies() {
                self.availableProxies = Self.sortedProxies(proxies)
            }
            await refreshWatchdog(forceDelayCheck: true)
            lastActionMessage = "设置已保存"
            lastErrorMessage = nil
        } catch {
            lastErrorMessage = "保存设置失败: \(error.localizedDescription)"
        }
    }

    public func completeOnboarding() async {
        settings.onboardingCompleted = true
        try? await database.saveSettings(settings)
    }

    public func autoDiscoverClashConfig(preferredMode: AccessMode? = nil) async {
        let targetMode = preferredMode ?? settings.accessMode
        if let discovered = ClashConfigDiscovery.discover(preferredMode: targetMode) {
            self.discoveredConfigInfo = discovered
            var updated = settings
            updated.accessMode = discovered.accessMode
            updated.clashAPIURL = discovered.controllerURL
            switch discovered.accessMode {
            case .flClashController:
                updated.ruleProviderPath = FlClashConfigPatcher.safeRuleProviderPath(for: updated)
                updated.blockRuleProviderPath = FlClashConfigPatcher.safeBlockRuleProviderPath(for: updated)
            case .vergeController:
                updated.ruleProviderPath = ClashVergeConfigPatcher.safeRuleProviderPath(for: updated)
                updated.blockRuleProviderPath = ClashVergeConfigPatcher.safeBlockRuleProviderPath(for: updated)
            case .standaloneCore:
                break
            }
            await saveSettings(updated, secret: discovered.secret)
            lastActionMessage = "已从 \(discovered.sourceName) 自动读取控制接口地址与密钥（\(discovered.controllerURL)）"
        } else {
            lastErrorMessage = "未找到 FlClash 或 Clash Verge 的本地配置文件"
        }
    }

    public func refreshAvailableProxies() async {
        do {
            let proxies = try await apiClient.getProxies()
            self.availableProxies = Self.sortedProxies(proxies)
            lastErrorMessage = nil
        } catch {
            lastErrorMessage = "读取出站列表失败: \(error.localizedDescription)"
        }
    }

    // MARK: - Verification Tools

    public func runEgressProbe() async {
        guard !isRunningEgressProbe else { return }
        isRunningEgressProbe = true
        defer { isRunningEgressProbe = false }

        // Ensure EgressProbe path is written into managed rules before probing
        _ = try? writeRuleFile()
        if settings.accessMode == .vergeController {
            _ = try? await reloadClashVergeConfig()
        } else {
            try? await apiClient.refreshRuleProvider(name: settings.ruleProviderName)
        }

        let result = await EgressProbeRunner.runProbe()
        self.lastEgressProbe = result

        let expected = settings.expectedEgressIP.trimmingCharacters(in: .whitespacesAndNewlines)
        if let ip = result.ip {
            if !expected.isEmpty && ip != expected {
                let alert = AlertRecord(
                    ts: Date(),
                    appID: nil,
                    type: .egressMismatch,
                    detail: "出口探针检测到 IP \(ip) 与预期出口 IP \(expected) 不一致"
                )
                try? await database.insertAlert(alert)
                self.alerts = (try? await database.fetchAlerts(limit: 200)) ?? self.alerts
                sendNotification(title: "出口 IP 与预期不符", body: alert.detail)
            }
            lastActionMessage = "出口探针结果: \(ip)（经 \(result.provider ?? "-")，耗时 \(result.latencyMs) ms）"
        } else {
            lastErrorMessage = "出口探针失败: \(result.error ?? "未知错误")"
        }
    }

    public func runBypassInspection(recordAlerts: Bool = true) async {
        guard !isRunningBypassScan, !isProtectionLost else { return }
        isRunningBypassScan = true
        defer { isRunningBypassScan = false }

        let knownSockets: Set<KnownClashSocket>
        if let snapshot = try? await apiClient.getConnections() {
            knownSockets = BypassInspector.knownSockets(from: snapshot)
        } else {
            knownSockets = []
        }

        let suspects = await BypassInspector.scan(
            apps: apps,
            tunAddresses: health.tunAddresses,
            allowLAN: settings.allowLAN,
            knownClashSockets: knownSockets
        )
        self.bypassSuspects = suspects

        let currentIDs = Set(suspects.map(\.id))
        let newSuspects = suspects.filter { !reportedBypassIDs.contains($0.id) }
        reportedBypassIDs = currentIDs

        if recordAlerts && !newSuspects.isEmpty {
            let now = Date()
            let uncooledSuspects = newSuspects.filter { suspect in
                let key = suspect.appID ?? suspect.command
                if let last = lastBypassAlertAt[key], now.timeIntervalSince(last) < 300 {
                    return false
                }
                return true
            }
            if !uncooledSuspects.isEmpty {
                for suspect in uncooledSuspects {
                    lastBypassAlertAt[suspect.appID ?? suspect.command] = now
                }
                let summary = uncooledSuspects.prefix(3).map { "\($0.appName ?? $0.command) (\($0.localEndpoint)->\($0.remoteEndpoint))" }.joined(separator: "; ")
                let alert = AlertRecord(
                    ts: now,
                    appID: uncooledSuspects.first?.appID,
                    type: .bypassSuspected,
                    detail: "旁路巡检发现 \(uncooledSuspects.count) 条新的直连 socket（未经过 TUN）: \(summary)"
                )
                try? await database.insertAlert(alert)
                self.alerts = (try? await database.fetchAlerts(limit: 200)) ?? self.alerts
                sendNotification(title: "RouteGuard 检测到旁路直连", body: alert.detail)
            }
        }
    }

    public func restartApp(_ app: ManagedApp) async {
        guard !isProtectionLost || isGuardianProtectingOfflineApps else {
            lastErrorMessage = "线路保护失效期间禁止重启受管应用，请先恢复 VPN 或安装断网守护后再重试"
            return
        }

        let targetPath = ManagedApp.normalizePath(app.bundlePath)
        let matching = NSWorkspace.shared.runningApplications.filter { running in
            guard let path = running.bundleURL?.path else { return false }
            return ManagedApp.normalizePath(path) == targetPath
        }

        for running in matching {
            running.terminate()
        }

        // Poll up to 5 seconds for graceful termination
        for _ in 0..<50 {
            if matching.allSatisfy(\.isTerminated) {
                break
            }
            try? await Task.sleep(for: .milliseconds(100))
        }

        for running in matching where !running.isTerminated {
            running.forceTerminate()
        }
        if matching.contains(where: { !$0.isTerminated }) {
            try? await Task.sleep(for: .milliseconds(300))
        }

        let appURL = URL(fileURLWithPath: app.bundlePath)
        let config = NSWorkspace.OpenConfiguration()
        do {
            _ = try await NSWorkspace.shared.openApplication(at: appURL, configuration: config)
            lastActionMessage = "已重启「\(app.name)」，正在重新检测直连状态"
            lastErrorMessage = nil
        } catch {
            lastErrorMessage = "启动「\(app.name)」失败: \(error.localizedDescription)"
            return
        }

        try? await Task.sleep(for: .seconds(3))
        await runBypassInspection(recordAlerts: false)
    }

    public func resumeAllFrozen() {
        Task {
            let summary = await watchdog.resumeAllFrozenManually()
            lastActionMessage = "已手动解冻 \(summary.affectedPIDs.count) 个进程（放行直到线路恢复）"
            await refreshWatchdog(forceDelayCheck: false)
        }
    }

    public func clearAllTrafficStats() async {
        do {
            try await database.clearTrafficStats()
            await refreshStatisticsData()
            lastActionMessage = "已清空全部流量统计与主机记录"
        } catch {
            lastErrorMessage = "清空统计失败: \(error.localizedDescription)"
        }
    }

    public func clearAllAlerts() async {
        do {
            try await database.clearAlerts()
            self.alerts = []
            lastActionMessage = "已清空告警记录"
        } catch {
            lastErrorMessage = "清空告警失败: \(error.localizedDescription)"
        }
    }

    // MARK: - Built-in Guardian Engine Management

    public func currentGuardianConfig() -> GuardianConfig {
        var effectiveSettings = settings
        effectiveSettings.lineEnabled = settings.lineEnabled && !isLineDownBlocked
        return GuardianConfig(settings: effectiveSettings, secret: apiSecret, apps: apps)
    }

    public func startEmbeddedGuardianIfReady() async {
        self.isGuardianInstalled = GuardianInstaller.hasRunnableAuthorizedHelper()
        self.isGuardianUpdateNeeded = GuardianInstaller.needsHelperUpdate()
        guard settings.onCoreDown == .blockNetwork, settings.masterEnabled else { return }
        if !self.isGuardianInstalled {
            return
        }
        if embeddedGuardian.startIfAuthorized() {
            for _ in 0..<24 {
                if let status = try? await guardianClient.syncConfig(currentGuardianConfig()) {
                    self.guardianStatus = status
                    self.lastSyncedGuardianPID = status.daemonPID
                    self.consecutiveGuardianIPCFailures = 0
                    return
                }
                try? await Task.sleep(for: .milliseconds(150))
            }
        }
    }

    public func refreshGuardianStatus() async {
        self.isGuardianInstalled = GuardianInstaller.hasRunnableAuthorizedHelper()
        self.isGuardianUpdateNeeded = GuardianInstaller.needsHelperUpdate()
        let shouldRunGuardian = self.isGuardianInstalled && settings.onCoreDown == .blockNetwork && settings.masterEnabled
        var justStarted = false
        if shouldRunGuardian && !embeddedGuardian.isRunning {
            justStarted = embeddedGuardian.startIfAuthorized()
        }

        if justStarted {
            for _ in 0..<10 {
                if let status = try? await guardianClient.syncConfig(currentGuardianConfig()) {
                    self.guardianStatus = status
                    self.lastSyncedGuardianPID = status.daemonPID
                    self.consecutiveGuardianIPCFailures = 0
                    return
                }
                try? await Task.sleep(for: .milliseconds(120))
            }
        }

        if let status = try? await guardianClient.fetchStatus() {
            self.consecutiveGuardianIPCFailures = 0
            if status.daemonPID != self.lastSyncedGuardianPID {
                if let synced = try? await guardianClient.syncConfig(currentGuardianConfig()) {
                    self.guardianStatus = synced
                    self.lastSyncedGuardianPID = synced.daemonPID
                    return
                }
            }
            self.guardianStatus = status
        } else {
            self.guardianStatus = nil
            if shouldRunGuardian {
                consecutiveGuardianIPCFailures += 1
                if consecutiveGuardianIPCFailures >= 4 || !embeddedGuardian.isRunning {
                    consecutiveGuardianIPCFailures = 0
                    lastSyncedGuardianPID = nil
                    embeddedGuardian.stop()
                    if embeddedGuardian.startIfAuthorized() {
                        for _ in 0..<12 {
                            if let synced = try? await guardianClient.syncConfig(currentGuardianConfig()) {
                                self.guardianStatus = synced
                                self.lastSyncedGuardianPID = synced.daemonPID
                                return
                            }
                            try? await Task.sleep(for: .milliseconds(150))
                        }
                    }
                }
            }
        }
    }

    public func syncGuardianConfig() async {
        self.isGuardianInstalled = GuardianInstaller.hasRunnableAuthorizedHelper()
        self.isGuardianUpdateNeeded = GuardianInstaller.needsHelperUpdate()
        let shouldRunGuardian = self.isGuardianInstalled && settings.onCoreDown == .blockNetwork && settings.masterEnabled
        if shouldRunGuardian && !embeddedGuardian.isRunning {
            _ = embeddedGuardian.startIfAuthorized()
        }
        let config = currentGuardianConfig()
        if let status = try? await guardianClient.syncConfig(config) {
            self.guardianStatus = status
            self.lastSyncedGuardianPID = status.daemonPID
            self.consecutiveGuardianIPCFailures = 0
        } else if shouldRunGuardian {
            // Brief retry if daemon just started
            for _ in 0..<6 {
                try? await Task.sleep(for: .milliseconds(150))
                if let status = try? await guardianClient.syncConfig(config) {
                    self.guardianStatus = status
                    self.lastSyncedGuardianPID = status.daemonPID
                    self.consecutiveGuardianIPCFailures = 0
                    return
                }
            }
            self.guardianStatus = nil
        } else {
            if embeddedGuardian.isRunning {
                try? await Task.sleep(for: .milliseconds(150))
                if let status = try? await guardianClient.syncConfig(config) {
                    self.guardianStatus = status
                    self.lastSyncedGuardianPID = status.daemonPID
                    return
                }
                embeddedGuardian.stop()
                lastSyncedGuardianPID = nil
            }
            self.guardianStatus = nil
        }
    }

    /// Authorizes the built-in helper once (no LaunchDaemon install) and starts it inside RouteGuard.app.
    /// This works from any bundle location: the helper is installed into a fixed root-owned directory and its
    /// binaries are staged in a temporary folder before elevation, so the app's own path plays no part.
    public func enableBuiltInGuardian() async {
        guard !isInstallingGuardian else { return }
        isInstallingGuardian = true
        defer { isInstallingGuardian = false }

        do {
            if !GuardianInstaller.isEmbeddedHelperAuthorized() {
                try await GuardianInstaller.authorizeEmbeddedHelper()
            }
            self.isGuardianInstalled = GuardianInstaller.hasRunnableAuthorizedHelper()
            self.isGuardianUpdateNeeded = GuardianInstaller.needsHelperUpdate()
            lastSyncedGuardianPID = nil
            consecutiveGuardianIPCFailures = 0
            embeddedGuardian.stop()
            guard embeddedGuardian.startIfAuthorized() else {
                lastErrorMessage = "内置断网守护启动失败，请确认应用包完整并重试"
                return
            }

            var connectedStatus: GuardianStatus?
            for _ in 0..<24 {
                try? await Task.sleep(for: .milliseconds(200))
                if let status = try? await guardianClient.syncConfig(currentGuardianConfig()) {
                    connectedStatus = status
                    self.guardianStatus = status
                    self.lastSyncedGuardianPID = status.daemonPID
                    if status.mode != .starting {
                        break
                    }
                }
            }
            await evaluateProtectionNow()
            if let status = self.guardianStatus ?? connectedStatus {
                lastActionMessage = "内置断网保护已就绪（PID \(status.daemonPID) · \(status.mode.displayName)），仅阻断受管应用，不影响本机其他应用"
                lastErrorMessage = nil
            } else {
                lastActionMessage = nil
                lastErrorMessage = "内置断网守护未能连接 IPC，请查看 \(GuardianConstants.logFilePath)"
            }
        } catch {
            self.isGuardianInstalled = GuardianInstaller.hasRunnableAuthorizedHelper()
            self.isGuardianUpdateNeeded = GuardianInstaller.needsHelperUpdate()
            lastErrorMessage = error.localizedDescription
        }
    }

    public func restartBuiltInGuardian() async {
        lastSyncedGuardianPID = nil
        consecutiveGuardianIPCFailures = 0
        embeddedGuardian.stop()
        self.guardianStatus = nil
        await enableBuiltInGuardian()
    }

    public func revokeBuiltInGuardian() async {
        guard !isInstallingGuardian else { return }
        isInstallingGuardian = true
        defer { isInstallingGuardian = false }

        lastSyncedGuardianPID = nil
        consecutiveGuardianIPCFailures = 0
        embeddedGuardian.stop()
        self.guardianStatus = nil
        do {
            try await GuardianInstaller.revokeEmbeddedHelper()
            self.isGuardianInstalled = GuardianInstaller.hasRunnableAuthorizedHelper()
            self.isGuardianUpdateNeeded = GuardianInstaller.needsHelperUpdate()
            lastActionMessage = "已撤销内置断网保护授权并清理相关系统文件"
            lastErrorMessage = nil
        } catch {
            self.isGuardianInstalled = GuardianInstaller.hasRunnableAuthorizedHelper()
            self.isGuardianUpdateNeeded = GuardianInstaller.needsHelperUpdate()
            lastErrorMessage = error.localizedDescription
        }
    }

    private func rediscoverReachableControllerIfNeeded(force: Bool = false) async -> Bool {
        guard settings.accessMode == .vergeController || settings.accessMode == .flClashController else {
            return false
        }
        let now = Date()
        if !force && now.timeIntervalSince(lastControllerRediscoveryAt) < 2.0 {
            return false
        }
        lastControllerRediscoveryAt = now

        let candidates = ClashConfigDiscovery.candidateEndpoints(forMode: settings.accessMode)
        for candidate in candidates {
            let probe = ClashAPIClient(baseURLString: candidate.url, secret: candidate.secret)
            guard (try? await probe.getVersion()) != nil else { continue }
            if candidate.url != settings.clashAPIURL || candidate.secret != apiSecret {
                self.settings.clashAPIURL = candidate.url
                self.apiSecret = candidate.secret
                try? await database.saveSettings(self.settings)
                await apiClient.updateCredentials(baseURLString: candidate.url, secret: candidate.secret)
                await syncGuardianConfig()
                if let proxies = try? await apiClient.getProxies() {
                    self.availableProxies = Self.sortedProxies(proxies)
                }
                return true
            }
            return false
        }

        // Cross-client auto-fallback: if the configured client's core is NOT running,
        // check whether the other supported client's core is actively running.
        let runningNames = Set(CoreProcessMonitor.discoverCoreProcesses().map(\.name))
        let vergeRunning = runningNames.contains("verge-mihomo") || runningNames.contains("verge-mihomo-alpha")
        let flClashRunning = runningNames.contains("FlClashCore")
        let otherMode: AccessMode? = {
            switch settings.accessMode {
            case .flClashController where !flClashRunning && vergeRunning:
                return .vergeController
            case .vergeController where !vergeRunning && flClashRunning:
                return .flClashController
            default:
                return nil
            }
        }()

        if let otherMode {
            for candidate in ClashConfigDiscovery.candidateEndpoints(forMode: otherMode) {
                let probe = ClashAPIClient(baseURLString: candidate.url, secret: candidate.secret)
                guard (try? await probe.getVersion()) != nil else { continue }
                self.settings.accessMode = otherMode
                self.settings.clashAPIURL = candidate.url
                switch otherMode {
                case .vergeController:
                    self.settings.ruleProviderPath = ClashVergeConfigPatcher.safeRuleProviderPath(for: self.settings)
                    self.settings.blockRuleProviderPath = ClashVergeConfigPatcher.safeBlockRuleProviderPath(for: self.settings)
                case .flClashController:
                    self.settings.ruleProviderPath = FlClashConfigPatcher.safeRuleProviderPath(for: self.settings)
                    self.settings.blockRuleProviderPath = FlClashConfigPatcher.safeBlockRuleProviderPath(for: self.settings)
                case .standaloneCore:
                    break
                }
                self.apiSecret = candidate.secret
                try? await database.saveSettings(self.settings)
                await apiClient.updateCredentials(baseURLString: candidate.url, secret: candidate.secret)
                _ = try? writeRuleFile()
                await syncGuardianConfig()
                if let proxies = try? await apiClient.getProxies() {
                    self.availableProxies = Self.sortedProxies(proxies)
                }
                return true
            }
        }
        return false
    }

    // MARK: - Helpers

    public func appEnforcementState(for app: ManagedApp) -> AppEnforcementState {
        if !settings.masterEnabled || !app.enabled {
            return .disabled
        }
        if isProtectionLost {
            if settings.onCoreDown == .blockNetwork && isGuardianProtectingOfflineApps {
                return .blocked
            }
            return settings.onCoreDown == .freeze ? .frozen : .impaired
        }
        if !settings.lineEnabled || isLineDownBlocked {
            if !health.coreReachable || !health.tunEnabled || liveStates[app.id]?.hasOffRoute == true {
                return .impaired
            }
            return .blocked
        }
        if bypassSuspects.contains(where: { $0.appID == app.id }) {
            return .impaired
        }
        if !health.coreReachable || !health.tunEnabled || !health.rulePlacedTop || !health.outboundValid {
            return .impaired
        }
        if liveStates[app.id]?.hasOffRoute == true {
            return .impaired
        }
        return .enforced
    }

    public func appIcon(for app: ManagedApp) -> NSImage {
        if let cached = iconCache[app.bundlePath] {
            return cached
        }
        let icon = NSWorkspace.shared.icon(forFile: app.bundlePath)
        iconCache[app.bundlePath] = icon
        return icon
    }

    private static func sortedProxies(_ map: [String: ClashProxyInfo]) -> [ClashProxyInfo] {
        map.values.sorted { lhs, rhs in
            if lhs.isWireGuard != rhs.isWireGuard {
                return lhs.isWireGuard
            }
            if lhs.isFallbackOrGroup != rhs.isFallbackOrGroup {
                return !lhs.isFallbackOrGroup
            }
            return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
        }
    }

    private func resolvedEgressProbePath() -> String? {
        if let cached = cachedEgressProbePath, FileManager.default.isExecutableFile(atPath: cached) {
            return cached
        }
        let resolved = EgressProbeRunner.locateProbeExecutable()
        cachedEgressProbePath = resolved
        return resolved
    }

    private func applyLaunchAtLogin(enabled: Bool) {
        guard Bundle.main.bundleURL.pathExtension == "app" else { return }
        if enabled && bundleEnvironment.requiresRelocationToApplications {
            lastErrorMessage = "请先将 RouteGuard.app 移至「应用程序」文件夹后再开启开机自动启动"
            return
        }
        do {
            if enabled {
                try SMAppService.mainApp.register()
            } else {
                try SMAppService.mainApp.unregister()
            }
        } catch {
            lastErrorMessage = "更新开机自启失败: \(error.localizedDescription)"
        }
    }

    private func sendNotification(title: String, body: String) {
        guard Bundle.main.bundleURL.pathExtension == "app" else { return }
        Task { @MainActor [weak self] in
            guard let self else { return }
            let center = UNUserNotificationCenter.current()
            let currentSettings = await center.notificationSettings()
            let allowed: Bool
            switch currentSettings.authorizationStatus {
            case .authorized, .provisional:
                allowed = true
            case .notDetermined:
                guard !self.hasRequestedNotificationAuth else { return }
                self.hasRequestedNotificationAuth = true
                allowed = (try? await center.requestAuthorization(options: [.alert, .sound])) ?? false
            default:
                allowed = false
            }
            guard allowed else { return }
            let content = UNMutableNotificationCenterContentHelper.makeContent(title: title, body: body)
            let req = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)
            try? await center.add(req)
        }
    }
}

private enum UNMutableNotificationCenterContentHelper {
    static func makeContent(title: String, body: String) -> UNMutableNotificationContent {
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        content.sound = .default
        return content
    }
}
