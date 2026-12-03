import Darwin
import Foundation
import RouteGuardCore

actor GuardianDaemon {
    private let mihomoBinaryPath: String?
    private let invokingUID: uid_t
    private let invokingGID: gid_t
    private let onShutdownRequested: (@Sendable () -> Void)?
    private var config: GuardianConfig
    private let routeController = RouteController()
    private let clashClient = ClashAPIClient()
    private let guardianClient: ClashAPIClient
    private let guardianSecret: String

    private var mihomoProcess: Process?
    private var mihomoGeneration: UInt64 = 0
    private var mihomoTUNActive: Bool = false
    private var currentMode: GuardianMode = .starting
    private var lastReason: String = "内置断网守护正在初始化"
    private var lastVPNTUNActive: Bool = false
    private var lastVPNRulesHealthy: Bool = false
    private var lastGuardianInterface: String?
    private var isShuttingDown = false
    private var isReconciling = false
    private var pendingReconcile = false
    private var pendingForceRouteVerify = false
    private var lastRouteSelfChangeAt: Date = .distantPast
    private var lastKnownVPNTUNIPs: [String] = ["198.18.0.1"]

    private var kernelMonitor: KernelRouteMonitor?
    private var ipcServer: UnixIPCServer?
    private var periodicTask: Task<Void, Never>?

    init(
        mihomoBinaryPath: String?,
        invokingUID: uid_t = 0,
        invokingGID: gid_t = 0,
        onShutdownRequested: (@Sendable () -> Void)? = nil
    ) {
        self.mihomoBinaryPath = mihomoBinaryPath
        self.invokingUID = invokingUID
        self.invokingGID = invokingGID
        self.onShutdownRequested = onShutdownRequested
        Self.ensureRuntimeDir()
        self.config = Self.loadPersistedConfig()
        self.guardianSecret = Self.generateRandomSecret()
        self.guardianClient = ClashAPIClient(
            baseURLString: GuardianConstants.guardianControllerURL,
            secret: guardianSecret
        )
    }

    func start() async {
        log("RouteGuardDaemon starting (pid=\(ProcessInfo.processInfo.processIdentifier), mihomo=\(mihomoBinaryPath ?? "missing"))")

        await clashClient.updateCredentials(
            baseURLString: config.clashAPIURL,
            secret: config.clashSecret
        )

        // Start local IPC server immediately so RouteGuard.app can connect & sync config right away.
        let server = UnixIPCServer(
            socketPath: GuardianConstants.socketPath,
            allowedUID: invokingUID,
            allowedGID: invokingGID
        ) { [weak self] req in
            guard let self else {
                return GuardianIPCResponse(ok: false, error: "守护服务已停止")
            }
            return await self.handleIPCRequest(req)
        }
        do {
            try server.start()
            self.ipcServer = server
            log("IPC server listening on \(GuardianConstants.socketPath)")
        } catch {
            log("Failed to start IPC server: \(error.localizedDescription)")
        }

        // Start warm Mihomo process in IDLE mode (tun.enable: false) so it causes ZERO network/DNS impact while VPN is ON.
        ensureMihomoRunning(tunEnabled: false)

        // Start kernel PF_ROUTE monitor for instant (<1ms) VPN teardown reaction.
        let monitor = KernelRouteMonitor { [weak self] in
            Task { [weak self] in
                await self?.handleKernelRouteEvent()
            }
        }
        monitor.start()
        self.kernelMonitor = monitor

        // Initial reconcile immediately.
        await reconcile(forceRouteVerify: true)

        // Periodic reconciliation loop (1.5s).
        periodicTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .milliseconds(1500))
                guard let self else { break }
                await self.reconcile(forceRouteVerify: false)
            }
        }
    }

    func shutdown() {
        guard !isShuttingDown else { return }
        isShuttingDown = true
        log("RouteGuardDaemon shutting down cleanly...")

        periodicTask?.cancel()
        periodicTask = nil
        kernelMonitor?.stop()
        kernelMonitor = nil
        ipcServer?.stop()
        ipcServer = nil

        routeController.disengageAllRoutes()
        stopMihomoSync()
        routeController.flushSystemDNSCache()
        log("RouteGuardDaemon shutdown complete.")
    }

    // MARK: - IPC

    private func handleIPCRequest(_ req: GuardianIPCRequest) async -> GuardianIPCResponse {
        switch req.op {
        case "status":
            return GuardianIPCResponse(ok: true, status: currentStatus())
        case "sync":
            guard let incoming = req.config else {
                return GuardianIPCResponse(ok: false, error: "缺少 config 参数")
            }
            await applyUpdatedConfig(incoming)
            return GuardianIPCResponse(ok: true, status: currentStatus())
        case "reconcile":
            await reconcile(forceRouteVerify: true)
            return GuardianIPCResponse(ok: true, status: currentStatus())
        case "shutdown":
            let callback = self.onShutdownRequested
            Task.detached(priority: .userInitiated) {
                try? await Task.sleep(for: .milliseconds(25))
                callback?()
            }
            return GuardianIPCResponse(ok: true, status: currentStatus())
        default:
            return GuardianIPCResponse(ok: false, error: "不支持的操作: \(req.op)")
        }
    }

    private func applyUpdatedConfig(_ incoming: GuardianConfig) async {
        let sanitized = incoming.sanitized()
        let previousMode = currentMode
        let previousEnabledIDs = Set(config.enabledApps.map(\.id))
        let newEnabledIDs = Set(sanitized.enabledApps.map(\.id))
        let allowLANChanged = sanitized.allowLAN != config.allowLAN
        let appsChanged = previousEnabledIDs != newEnabledIDs
        let masterChanged = sanitized.masterEnabled != config.masterEnabled
        let lineChanged = sanitized.lineEnabled != config.lineEnabled
        let appWasDisabled = !previousEnabledIDs.subtracting(newEnabledIDs).isEmpty
        self.config = sanitized
        Self.persistConfig(sanitized)

        await clashClient.updateCredentials(
            baseURLString: sanitized.clashAPIURL,
            secret: sanitized.clashSecret
        )

        // Only rewrite the rule file when the enabled set or master switch actually changed. The app syncs its
        // config frequently, and needlessly rewriting/refreshing here used to churn the Guardian Mihomo, which
        // briefly drops to an empty rule set and lets selected apps through.
        let rulesChanged = appsChanged || masterChanged
        if rulesChanged {
            writeRulesYAML(for: sanitized)
        }
        if allowLANChanged || !FileManager.default.fileExists(atPath: GuardianConstants.mihomoActiveConfigPath) {
            writeMihomoYAMLFiles(allowLAN: sanitized.allowLAN)
        }

        if mihomoProcess?.isRunning == true, rulesChanged || allowLANChanged {
            if allowLANChanged {
                let targetPath = mihomoTUNActive
                    ? GuardianConstants.mihomoActiveConfigPath
                    : GuardianConstants.mihomoIdleConfigPath
                try? await guardianClient.reloadConfig(path: targetPath)
            }
            var unauthorizedDetected = false
            do {
                try await guardianClient.refreshRuleProvider(name: "managed-apps")
            } catch ClashAPIError.httpStatus(401, _) {
                unauthorizedDetected = true
            } catch {
                let targetPath = mihomoTUNActive
                    ? GuardianConstants.mihomoActiveConfigPath
                    : GuardianConstants.mihomoIdleConfigPath
                do {
                    try await guardianClient.reloadConfig(path: targetPath)
                } catch ClashAPIError.httpStatus(401, _) {
                    unauthorizedDetected = true
                } catch {
                    // Best-effort reload
                }
            }
            if unauthorizedDetected {
                log("Guardian Mihomo API returned HTTP 401; cleaning up interloper Mihomo processes and restarting cleanly")
                let wasTUN = mihomoTUNActive
                await stopMihomoAsync()
                await cleanupInterloperMihomoProcesses()
                ensureMihomoRunning(tunEnabled: wasTUN)
                for _ in 0..<20 {
                    if (try? await guardianClient.getVersion()) != nil {
                        break
                    }
                    try? await Task.sleep(for: .milliseconds(50))
                }
                let targetPath = wasTUN
                    ? GuardianConstants.mihomoActiveConfigPath
                    : GuardianConstants.mihomoIdleConfigPath
                try? await guardianClient.reloadConfig(path: targetPath)
                try? await guardianClient.refreshRuleProvider(name: "managed-apps")
            }
            // Close active connections in Guardian Mihomo so a disabled app's sockets do not linger.
            if appWasDisabled {
                _ = try? await guardianClient.closeConnections { _ in true }
            }
        }

        // Flush stale Clash Fake-IPs whenever an app leaves control or the master switch goes off. The
        // system DNS cache keeps resolving names to 198.18.x.x after the rules change, and those addresses are
        // then rejected or mis-routed, which is why a released app could not reach the local network. This does
        // not depend on the Guardian Mihomo child, which is idle while the VPN is up.
        if GuardianDecisionEngine.shouldFlushDNSCacheOnConfigChange(
            appWasDisabled: appWasDisabled,
            masterDisabled: !sanitized.masterEnabled,
            wasBlocking: previousMode == .blocking
        ) {
            routeController.flushSystemDNSCache()
        }

        // Force a full route verify only when something that affects routing changed; otherwise keep the
        // cheap periodic reconcile. Repeated forced re-engages were a large part of the log/reload churn.
        await reconcile(forceRouteVerify: rulesChanged || lineChanged || allowLANChanged)
    }

    // MARK: - Fast Kernel Event & Full Reconcile

    private func handleKernelRouteEvent() async {
        guard !isShuttingDown else { return }

        let sinceSelfWrite = Date().timeIntervalSince(lastRouteSelfChangeAt)
        if sinceSelfWrite < 0.35 {
            return
        }

        // FAST PATH: If we were yielded to VPN and VPN's TUN just disappeared, trigger immediate reconcile!
        if currentMode == .yieldedToVPN && config.masterEnabled && !config.enabledApps.isEmpty {
            let liveUTUNs = BypassInspector.liveUTUNInterfaces()
            let vpnStillUp = BypassInspector.isTUNInterfaceActive(
                device: nil,
                configuredCIDRs: lastKnownVPNTUNIPs,
                liveInterfaces: liveUTUNs
            )
            if !vpnStillUp {
                log("Fast-path PF_ROUTE: VPN TUN disappeared, switching to BLOCKING immediately")
                await reconcile(forceRouteVerify: true)
                return
            }
        }

        await reconcile(forceRouteVerify: false)
    }

    private func reconcile(forceRouteVerify: Bool) async {
        guard !isShuttingDown else { return }
        if isReconciling {
            pendingReconcile = true
            pendingForceRouteVerify = pendingForceRouteVerify || forceRouteVerify
            return
        }
        isReconciling = true
        defer {
            isReconciling = false
            pendingReconcile = false
            pendingForceRouteVerify = false
        }

        var nextForce = forceRouteVerify
        while !isShuttingDown {
            await reconcileOnce(forceRouteVerify: nextForce)
            guard pendingReconcile && !isShuttingDown else { break }
            nextForce = pendingForceRouteVerify
            pendingReconcile = false
            pendingForceRouteVerify = false
        }
    }

    private func reconcileOnce(forceRouteVerify: Bool) async {
        guard !isShuttingDown else { return }

        let enabledApps = config.enabledApps
        let needGuardian = config.masterEnabled && !enabledApps.isEmpty

        if !needGuardian {
            let wasBlocking = (currentMode == .blocking)
            await disableGuardianTUNAndRoutes(flushDNS: wasBlocking)
            currentMode = .paused
            lastReason = config.masterEnabled ? "暂无启用的受管应用" : "全局管控已暂停"
            return
        }

        // Inspect FlClash / Clash Verge VPN health via loopback / unix REST API
        let liveUTUNs = BypassInspector.liveUTUNInterfaces()
        let vpnState = await inspectVPNState(liveUTUNs: liveUTUNs, enabledAppsCount: enabledApps.count)
        lastVPNTUNActive = vpnState.tunActive
        lastVPNRulesHealthy = vpnState.rulesHealthy
        if !vpnState.tunCIDRs.isEmpty {
            lastKnownVPNTUNIPs = vpnState.tunCIDRs
        }

        let decision = GuardianDecisionEngine.evaluate(
            GuardianEvaluationInput(
                masterEnabled: config.masterEnabled,
                enabledAppCount: enabledApps.count,
                lineEnabled: config.lineEnabled,
                vpnCoreReachable: vpnState.coreReachable,
                vpnTUNActive: vpnState.tunActive,
                vpnRuleModeActive: vpnState.ruleModeActive,
                vpnRulesHealthy: vpnState.rulesHealthy
            )
        )

        let previousMode = currentMode
        currentMode = decision.mode
        lastReason = decision.reason

        switch decision.mode {
        case .blocking:
            guard let guardIface = await enableGuardianTUN() else {
                // Fail-safe: NEVER leave routes engaged if Guardian TUN failed to start!
                routeController.disengageAllRoutes()
                currentMode = .error
                lastReason = "内置断网守护 TUN 启动失败（已释放路由以保证本机正常联网）"
                return
            }
            if previousMode != .blocking || !routeController.isOverrideEngaged || forceRouteVerify {
                log("Mode -> BLOCKING on \(guardIface) (\(decision.reason))")
                lastRouteSelfChangeAt = Date()
                try? await guardianClient.refreshRuleProvider(name: "managed-apps")
                routeController.engageOverrideRoutes(guardianInterface: guardIface)
                if previousMode == .yieldedToVPN {
                    // Flush stale VPN Fake-IPs (198.18.x.x) so unselected apps immediately resolve real local IPs
                    routeController.flushSystemDNSCache()
                }
            } else {
                routeController.verifyOverrideRoutesPresent(guardianInterface: guardIface)
            }

        case .yieldedToVPN:
            if previousMode != .yieldedToVPN || routeController.isOverrideEngaged || mihomoTUNActive || forceRouteVerify {
                log("Mode -> YIELDED_TO_VPN (\(decision.reason))")
                await disableGuardianTUNAndRoutes(flushDNS: previousMode == .blocking)
            }

        case .paused:
            if previousMode != .paused || routeController.isOverrideEngaged || mihomoTUNActive {
                log("Mode -> PAUSED")
                await disableGuardianTUNAndRoutes(flushDNS: previousMode == .blocking)
            }

        case .starting, .error:
            break
        }
    }

    private func enableGuardianTUN() async -> String? {
        ensureMihomoRunning(tunEnabled: true)
        guard mihomoProcess?.isRunning == true else { return nil }

        if !mihomoTUNActive {
            writeRulesYAML(for: config)
            writeMihomoYAMLFiles(allowLAN: config.allowLAN)
            // Wait briefly for Guardian Mihomo API if it just launched; recover if an orphan Mihomo holds port 19099 (401)
            for _ in 0..<20 {
                do {
                    _ = try await guardianClient.getVersion()
                    break
                } catch ClashAPIError.httpStatus(401, _) {
                    log("Detected HTTP 401 on Guardian Mihomo API; terminating interloper Mihomo processes and restarting active")
                    await stopMihomoAsync()
                    await cleanupInterloperMihomoProcesses()
                    ensureMihomoRunning(tunEnabled: true)
                    for _ in 0..<20 {
                        if (try? await guardianClient.getVersion()) != nil {
                            break
                        }
                        try? await Task.sleep(for: .milliseconds(50))
                    }
                    break
                } catch {
                    try? await Task.sleep(for: .milliseconds(50))
                }
            }
            var reloaded = false
            for attempt in 0..<3 {
                do {
                    try await guardianClient.reloadConfig(path: GuardianConstants.mihomoActiveConfigPath)
                    mihomoTUNActive = true
                    reloaded = true
                    break
                } catch ClashAPIError.httpStatus(401, _) {
                    log("Reload returned HTTP 401; terminating interloper Mihomo processes and restarting active")
                    await stopMihomoAsync()
                    await cleanupInterloperMihomoProcesses()
                    ensureMihomoRunning(tunEnabled: true)
                    break
                } catch {
                    // A transient failure (e.g. controller briefly busy) must not tear down the whole process:
                    // each restart leaves a short window with no routes, during which selected apps go direct.
                    log("Guardian TUN reload attempt \(attempt + 1) failed: \(error.localizedDescription)")
                    try? await Task.sleep(for: .milliseconds(200))
                }
            }
            if !reloaded && !(mihomoProcess?.isRunning == true) {
                ensureMihomoRunning(tunEnabled: true)
            }
        }

        if let existing = findGuardianTUNInterface(in: BypassInspector.liveUTUNInterfaces()) {
            lastGuardianInterface = existing
            mihomoTUNActive = true
            return existing
        }

        await waitForGuardianTUN(timeoutSeconds: 4)
        if let ready = lastGuardianInterface,
           findGuardianTUNInterface(in: BypassInspector.liveUTUNInterfaces()) != nil {
            mihomoTUNActive = true
            return ready
        }
        return nil
    }

    private func disableGuardianTUNAndRoutes(flushDNS: Bool) async {
        lastRouteSelfChangeAt = Date()
        routeController.disengageAllRoutes()
        if mihomoTUNActive, mihomoProcess?.isRunning == true {
            _ = try? await guardianClient.closeConnections { _ in true }
            do {
                try await guardianClient.reloadConfig(path: GuardianConstants.mihomoIdleConfigPath)
                mihomoTUNActive = false
                lastGuardianInterface = nil
            } catch {
                await stopMihomoAsync()
                ensureMihomoRunning(tunEnabled: false)
            }
        } else {
            mihomoTUNActive = false
            lastGuardianInterface = nil
        }
        if flushDNS {
            routeController.flushSystemDNSCache()
        }
    }

    private struct VPNInspectionResult {
        var coreReachable: Bool
        var tunActive: Bool
        var ruleModeActive: Bool
        var rulesHealthy: Bool
        var tunCIDRs: [String]
    }

    private func inspectVPNState(liveUTUNs: [ActiveTUNInterface], enabledAppsCount: Int) async -> VPNInspectionResult {
        do {
            let cfg = try await clashClient.getConfigs()
            let modeLower = (cfg.mode ?? "rule").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let ruleModeActive = modeLower.isEmpty || modeLower == "rule"
            let tunConfigEnabled = cfg.tun?.enable ?? false
            let tunDevice = cfg.tun?.device ?? ""
            let tunAddresses = cfg.tun?.inet4Address ?? []
            let nonGuardianUTUNs = liveUTUNs.filter { !GuardianConstants.guardianTUNIPs.contains($0.address) }
            let tunLive = BypassInspector.isTUNInterfaceActive(
                device: tunDevice,
                configuredCIDRs: tunAddresses.isEmpty ? ["198.18.0.1/30"] : tunAddresses,
                liveInterfaces: nonGuardianUTUNs
            )
            let tunActive = tunConfigEnabled && tunLive

            guard tunActive && ruleModeActive else {
                return VPNInspectionResult(
                    coreReachable: true,
                    tunActive: tunActive,
                    ruleModeActive: ruleModeActive,
                    rulesHealthy: false,
                    tunCIDRs: tunAddresses
                )
            }

            let rules = try await clashClient.getRules()
            let providers = try await clashClient.getRuleProviders()
            let proxies = try await clashClient.getProxies()

            var settingsProxy = AppSettings()
            settingsProxy.wgOutboundName = config.wgOutboundName
            settingsProxy.ruleProviderName = config.ruleProviderName
            settingsProxy.blockRuleProviderName = config.blockRuleProviderName
            settingsProxy.allowLAN = config.allowLAN
            settingsProxy.masterEnabled = config.masterEnabled
            settingsProxy.lineEnabled = config.lineEnabled

            let expectedMinRules = config.lineEnabled ? enabledAppsCount : 0
            let placement = ClashAPIClient.evaluateRulePlacement(
                rules: rules,
                providers: providers,
                proxies: proxies,
                settings: settingsProxy,
                expectedMinRuleCount: expectedMinRules
            )

            var rulesHealthy = placement.isFullyValid
            if rulesHealthy && !config.lineEnabled && enabledAppsCount > 0 {
                let blockName = config.blockRuleProviderName.trimmingCharacters(in: .whitespacesAndNewlines)
                let blockProvider = blockName.isEmpty ? nil : providers[blockName]
                let blockCountOK = (blockProvider?.ruleCount ?? 0) >= enabledAppsCount
                let blockRuleIdx = rules.firstIndex {
                    !$0.isDisabled
                        && $0.normalizedType == "ruleset"
                        && $0.payload == blockName
                        && $0.proxy.uppercased() == "REJECT"
                }
                let blockBeforeManaged: Bool = {
                    guard let bIdx = blockRuleIdx else { return false }
                    if let mIdx = placement.ruleIndex {
                        return bIdx < mIdx
                    }
                    return true
                }()
                if !blockCountOK || !blockBeforeManaged {
                    rulesHealthy = false
                }
            }

            return VPNInspectionResult(
                coreReachable: true,
                tunActive: true,
                ruleModeActive: true,
                rulesHealthy: rulesHealthy,
                tunCIDRs: tunAddresses
            )
        } catch {
            return VPNInspectionResult(
                coreReachable: false,
                tunActive: false,
                ruleModeActive: false,
                rulesHealthy: false,
                tunCIDRs: []
            )
        }
    }

    // MARK: - Mihomo Child Process Management

    private func ensureMihomoRunning(tunEnabled: Bool) {
        if let proc = mihomoProcess, proc.isRunning {
            return
        }
        guard let binaryPath = mihomoBinaryPath, FileManager.default.isExecutableFile(atPath: binaryPath) else {
            currentMode = .error
            lastReason = "缺少内置守护内核 (mihomo)"
            return
        }

        Self.ensureRuntimeDir()
        writeRulesYAML(for: config)
        writeMihomoYAMLFiles(allowLAN: config.allowLAN)

        let configPath = tunEnabled
            ? GuardianConstants.mihomoActiveConfigPath
            : GuardianConstants.mihomoIdleConfigPath

        mihomoGeneration &+= 1
        let generation = mihomoGeneration

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: binaryPath)
        proc.arguments = [
            "-d", GuardianConstants.runtimeDir,
            "-f", configPath
        ]
        proc.environment = Self.sanitizedChildEnvironment
        // Pipe both stdout and stderr to daemon log so Mihomo diagnostics are never lost.
        proc.standardOutput = FileHandle.standardError
        proc.standardError = FileHandle.standardError
        proc.terminationHandler = { [weak self] finished in
            Task { [weak self] in
                await self?.handleMihomoTerminated(status: finished.terminationStatus, generation: generation)
            }
        }
        do {
            try proc.run()
            self.mihomoProcess = proc
            self.mihomoTUNActive = tunEnabled
            log("Started Guardian Mihomo (pid=\(proc.processIdentifier), tun=\(tunEnabled))")
        } catch {
            currentMode = .error
            lastReason = "启动内置守护 Mihomo 失败: \(error.localizedDescription)"
            log("Failed to launch Guardian Mihomo: \(error.localizedDescription)")
        }
    }

    private func handleMihomoTerminated(status: Int32, generation: UInt64) async {
        guard !isShuttingDown, generation == mihomoGeneration else { return }
        log("Guardian Mihomo exited unexpectedly (status=\(status)); releasing routes immediately and restarting...")
        // FAIL-SAFE: Immediately remove routes if Mihomo dies so unselected apps NEVER lose internet!
        routeController.disengageAllRoutes()
        mihomoProcess = nil
        mihomoTUNActive = false
        lastGuardianInterface = nil
        try? await Task.sleep(for: .seconds(1))
        guard !isShuttingDown, generation == mihomoGeneration else { return }
        ensureMihomoRunning(tunEnabled: false)
        await reconcile(forceRouteVerify: true)
    }

    private func stopMihomoAsync() async {
        mihomoGeneration &+= 1
        guard let proc = mihomoProcess else { return }
        proc.terminationHandler = nil
        mihomoProcess = nil
        mihomoTUNActive = false
        lastGuardianInterface = nil
        if proc.isRunning {
            proc.terminate()
            let deadline = Date().addingTimeInterval(2)
            while proc.isRunning && Date() < deadline {
                try? await Task.sleep(for: .milliseconds(50))
            }
            if proc.isRunning {
                _ = Darwin.kill(proc.processIdentifier, SIGKILL)
            }
        }
    }

    private func stopMihomoSync() {
        mihomoGeneration &+= 1
        guard let proc = mihomoProcess else { return }
        proc.terminationHandler = nil
        mihomoProcess = nil
        mihomoTUNActive = false
        lastGuardianInterface = nil
        if proc.isRunning {
            proc.terminate()
            let deadline = Date().addingTimeInterval(2)
            while proc.isRunning && Date() < deadline {
                Thread.sleep(forTimeInterval: 0.05)
            }
            if proc.isRunning {
                _ = Darwin.kill(proc.processIdentifier, SIGKILL)
            }
        }
    }

    private func cleanupInterloperMihomoProcesses() async {
        let ownPID = mihomoProcess?.processIdentifier
        let targetPath = ManagedApp.normalizePath(GuardianConstants.embeddedMihomoPath)
        let interloperPIDs: [pid_t] = ProcessController.listProcessPaths().compactMap { entry in
            guard entry.pid > 1, entry.pid != ownPID else { return nil }
            let normalized = ManagedApp.normalizePath(entry.path)
            return normalized == targetPath ? entry.pid : nil
        }
        guard !interloperPIDs.isEmpty else { return }

        log("Terminating \(interloperPIDs.count) interloper Guardian Mihomo process(es): \(interloperPIDs)")
        for pid in interloperPIDs {
            _ = Darwin.kill(pid, SIGTERM)
        }
        let deadline = Date().addingTimeInterval(0.5)
        var remaining = interloperPIDs
        while !remaining.isEmpty && Date() < deadline {
            try? await Task.sleep(for: .milliseconds(50))
            remaining = remaining.filter { Darwin.kill($0, 0) == 0 }
        }
        for pid in remaining {
            _ = Darwin.kill(pid, SIGKILL)
        }
    }

    private func waitForGuardianTUN(timeoutSeconds: Double) async {
        let deadline = Date().addingTimeInterval(timeoutSeconds)
        while Date() < deadline && !isShuttingDown {
            let live = BypassInspector.liveUTUNInterfaces()
            if let iface = findGuardianTUNInterface(in: live) {
                lastGuardianInterface = iface
                log("Guardian TUN ready on \(iface) (\(GuardianConstants.guardianIPv4))")
                return
            }
            try? await Task.sleep(for: .milliseconds(50))
        }
    }

    private func findGuardianTUNInterface(in interfaces: [ActiveTUNInterface]) -> String? {
        interfaces.first(where: { $0.address == GuardianConstants.guardianIPv4 })?.name
    }

    // MARK: - Files & Status

    private func writeRulesYAML(for cfg: GuardianConfig) {
        let yaml = GuardianConfigGenerator.generateManagedAppsYAML(config: cfg)
        Self.writeIfChanged(yaml, to: GuardianConstants.rulesFilePath)
    }

    private func writeMihomoYAMLFiles(allowLAN: Bool) {
        let activeYAML = GuardianConfigGenerator.generateMihomoYAML(
            secret: guardianSecret,
            allowLAN: allowLAN,
            tunEnabled: true,
            rulesFilePath: GuardianConstants.rulesFilePath
        )
        let idleYAML = GuardianConfigGenerator.generateMihomoYAML(
            secret: guardianSecret,
            allowLAN: allowLAN,
            tunEnabled: false,
            rulesFilePath: GuardianConstants.rulesFilePath
        )
        Self.writeIfChanged(activeYAML, to: GuardianConstants.mihomoActiveConfigPath)
        _ = Darwin.chmod(GuardianConstants.mihomoActiveConfigPath, 0o600)
        Self.writeIfChanged(idleYAML, to: GuardianConstants.mihomoIdleConfigPath)
        _ = Darwin.chmod(GuardianConstants.mihomoIdleConfigPath, 0o600)
    }

    /// Writes only when the content differs, so frequent config syncs do not rewrite live files.
    private static func writeIfChanged(_ yaml: String, to path: String) {
        if let existing = try? String(contentsOfFile: path, encoding: .utf8), existing == yaml {
            return
        }
        try? RuleGenerator.writeAtomically(yaml: yaml, to: path)
    }

    private func currentStatus() -> GuardianStatus {
        let proc = mihomoProcess
        return GuardianStatus(
            mode: currentMode,
            daemonPID: ProcessInfo.processInfo.processIdentifier,
            mihomoPID: (proc?.isRunning == true) ? proc?.processIdentifier : nil,
            mihomoRunning: proc?.isRunning == true,
            guardianTUNInterface: lastGuardianInterface,
            routesEngaged: routeController.isOverrideEngaged,
            vpnTUNActive: lastVPNTUNActive,
            vpnRulesHealthy: lastVPNRulesHealthy,
            managedAppCount: config.enabledApps.count,
            reason: lastReason,
            updatedAt: Date()
        )
    }

    private static let sanitizedChildEnvironment: [String: String] = [
        "PATH": "/usr/sbin:/sbin:/usr/bin:/bin",
        "HOME": GuardianConstants.runtimeDir,
        "TMPDIR": GuardianConstants.runtimeDir
    ]

    private static func ensureRuntimeDir() {
        var st = stat()
        if lstat(GuardianConstants.runtimeDir, &st) == 0 && (st.st_mode & S_IFMT) == S_IFLNK {
            Darwin.unlink(GuardianConstants.runtimeDir)
        }
        try? FileManager.default.createDirectory(
            atPath: GuardianConstants.runtimeDir,
            withIntermediateDirectories: true
        )
        _ = Darwin.chown(GuardianConstants.runtimeDir, 0, 0)
        _ = Darwin.chmod(GuardianConstants.runtimeDir, 0o700)
    }

    private static func loadPersistedConfig() -> GuardianConfig {
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: GuardianConstants.configFilePath)),
              let decoded = try? JSONDecoder().decode(GuardianConfig.self, from: data) else {
            return GuardianConfig()
        }
        return decoded.sanitized()
    }

    private static func persistConfig(_ config: GuardianConfig) {
        ensureRuntimeDir()
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let data = try? encoder.encode(config) else { return }
        let url = URL(fileURLWithPath: GuardianConstants.configFilePath)
        try? data.write(to: url, options: .atomic)
        _ = Darwin.chmod(GuardianConstants.configFilePath, 0o600)
    }

    private static func generateRandomSecret() -> String {
        let alphabet = Array("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
        var rng = SystemRandomNumberGenerator()
        return String((0..<32).map { _ in alphabet[Int.random(in: 0..<alphabet.count, using: &rng)] })
    }

    private func log(_ message: String) {
        let ts = ISO8601DateFormatter().string(from: Date())
        fputs("[\(ts)] \(message)\n", stderr)
        fflush(stderr)
    }
}
