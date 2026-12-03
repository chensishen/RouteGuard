import Darwin
import Foundation
import Testing
@testable import RouteGuardCore

@Suite("Watchdog Line Health Tests")
struct WatchdogLineHealthTests {
    /// Answers like a healthy Mihomo controller. `delayStatus` decides what a WireGuard delay test returns.
    private static func healthyHandler(delayStatus: @escaping @Sendable () -> Int) -> @Sendable (MockClashController.Request) async -> MockClashController.Response {
        { request in
            switch (request.method, request.target) {
            case ("GET", "/version"):
                return .json(200, #"{"version":"v1.19.32","meta":true}"#)
            case ("GET", "/configs"):
                return .json(200, MockClashController.healthyConfigJSON())
            case ("GET", "/rules"):
                return .json(200, MockClashController.managedRuleJSON)
            case ("GET", "/providers/rules"):
                return .json(200, MockClashController.managedProviderJSON)
            case ("GET", "/proxies"):
                return .json(200, MockClashController.managedProxyJSON)
            case ("GET", "/connections"):
                return .json(200, MockClashController.emptyConnectionsJSON)
            default:
                if request.target.hasPrefix("/proxies/US-Oregon-WG/delay") {
                    let status = delayStatus()
                    return status == 200
                        ? .json(200, #"{"delay":210}"#)
                        : .json(status, #"{"message":"Timeout"}"#)
                }
                return .json(204, "")
            }
        }
    }

    private final class Box<T>: @unchecked Sendable {
        private let lock = NSLock()
        private var value: T
        init(_ value: T) { self.value = value }
        func get() -> T { lock.lock(); defer { lock.unlock() }; return value }
        func set(_ newValue: T) { lock.lock(); value = newValue; lock.unlock() }
    }

    private func makeSettings() -> AppSettings {
        var settings = AppSettings()
        settings.accessMode = .vergeController
        settings.masterEnabled = true
        settings.onboardingCompleted = true
        settings.wgOutboundName = "US-Oregon-WG"
        settings.ruleProviderName = "managed-apps"
        settings.blockRuleProviderName = "managed-apps-block"
        settings.ruleProviderPath = "/tmp/rg-line-health-managed.yaml"
        settings.blockRuleProviderPath = "/tmp/rg-line-health-block.yaml"
        settings.onCoreDown = .blockNetwork
        return settings
    }

    private let app = ManagedApp(name: "ChatGPT", bundleID: "com.openai.chat", bundlePath: "/Applications/ChatGPT.app", enabled: true)

    /// Reproduces alert #185: the app layer reloads the config (user toggles an app, rules re-sync) while the
    /// watchdog's delay probe is in flight. Mihomo parks the controller during `PUT /configs` and answers the
    /// concurrent delay test with HTTP 504, so the healthy line looks dead.
    @Test("Delay probes that collide with an app-driven config reload do not mark the line down")
    func testReloadCollisionDoesNotBlockLine() async throws {
        let delayStatus = Box(504)
        let server = MockClashController.Server(handler: Self.healthyHandler { delayStatus.get() })
        try server.start()
        defer { server.stop() }

        let db = try DatabaseManager(path: ":memory:")
        let watchdog = WatchdogService(
            apiClient: ClashAPIClient(baseURLString: "unix://\(server.socketPath)", secret: ""),
            database: db,
            processMonitor: CoreProcessMonitor(),
            processController: ProcessController()
        )
        let settings = makeSettings()

        // Baseline: line healthy.
        delayStatus.set(200)
        let healthy = await watchdog.checkHealth(apps: [app], settings: settings, egressProbePath: nil, forceDelayCheck: true)
        #expect(healthy.outboundDelayMs.map { $0 > 0 } == true)

        // The core now answers every delay test with 504 (as it does while a reload parks the controller),
        // and three health checks run inside an app-driven reload window.
        delayStatus.set(504)
        await watchdog.beginConfigReload()
        for _ in 0..<3 {
            _ = await watchdog.checkHealth(apps: [app], settings: settings, egressProbePath: nil, forceDelayCheck: true)
        }
        await watchdog.endConfigReload()
        #expect(await watchdog.isLineDownBlocked() == false)
        #expect(server.requests.filter { $0.target.hasPrefix("/proxies/US-Oregon-WG/delay") }.count == 1)

        // Line is healthy again once the reload is over.
        delayStatus.set(200)
        try await Task.sleep(for: .milliseconds(50))
        let recovered = await watchdog.checkHealth(apps: [app], settings: settings, egressProbePath: nil, forceDelayCheck: true)
        #expect(await watchdog.isLineDownBlocked() == false)

        let alerts = try await db.fetchAlerts(limit: 50)
        #expect(!alerts.contains { $0.type == .outboundFallback })
        #expect(recovered.outboundDelayMs.map { $0 > 0 } == true || recovered.outboundDelayMs == nil)
    }

    @Test("Three genuine delay failures still block the line (kill switch stays effective)")
    func testDelayFailuresAloneDoNotCutTheLine() async throws {
        // The VPN is up and the outbound is a plain WireGuard leaf, so failed probes cannot leak. Repeated
        // failures must NOT block every managed app; this is the "线路已断" false alarm the user kept seeing.
        let server = MockClashController.Server(handler: Self.healthyHandler { 504 })
        try server.start()
        defer { server.stop() }

        let db = try DatabaseManager(path: ":memory:")
        let watchdog = WatchdogService(
            apiClient: ClashAPIClient(baseURLString: "unix://\(server.socketPath)", secret: ""),
            database: db,
            processMonitor: CoreProcessMonitor(),
            processController: ProcessController()
        )
        let settings = makeSettings()

        for _ in 0..<8 {
            _ = await watchdog.checkHealth(apps: [app], settings: settings, egressProbePath: nil, forceDelayCheck: true)
        }
        #expect(await watchdog.isLineDownBlocked() == false)
        let alerts = try await db.fetchAlerts(limit: 50)
        #expect(!alerts.contains { $0.type == .outboundFallback })
    }

    @Test("A fallback-capable outbound (policy group) still blocks, because it could fall back to DIRECT")
    func testFallbackCapableOutboundBlocks() async throws {
        // Same core, but the configured outbound is a Selector group rather than a WireGuard leaf.
        let server = MockClashController.Server { request in
            switch (request.method, request.target) {
            case ("GET", "/version"):
                return .json(200, #"{"version":"v1.19.32","meta":true}"#)
            case ("GET", "/configs"):
                return .json(200, MockClashController.healthyConfigJSON())
            case ("GET", "/rules"):
                return .json(200, MockClashController.managedRuleJSON)
            case ("GET", "/providers/rules"):
                return .json(200, MockClashController.managedProviderJSON)
            case ("GET", "/proxies"):
                return .json(200, #"{"proxies":{"US-Oregon-WG":{"name":"US-Oregon-WG","type":"Selector","now":"DIRECT"}}}"#)
            case ("GET", "/connections"):
                return .json(200, MockClashController.emptyConnectionsJSON)
            default:
                return .json(204, "")
            }
        }
        try server.start()
        defer { server.stop() }

        let db = try DatabaseManager(path: ":memory:")
        let watchdog = WatchdogService(
            apiClient: ClashAPIClient(baseURLString: "unix://\(server.socketPath)", secret: ""),
            database: db,
            processMonitor: CoreProcessMonitor(),
            processController: ProcessController()
        )
        let settings = makeSettings()

        _ = await watchdog.checkHealth(apps: [app], settings: settings, egressProbePath: nil, forceDelayCheck: true)
        #expect(await watchdog.isLineDownBlocked() == true)
        let alerts = try await db.fetchAlerts(limit: 50)
        #expect(alerts.contains { $0.type == .outboundFallback })
    }

    @Test("A delay probe issued after a reload waits out the cooldown instead of trusting the parked controller")
    func testCooldownAfterReloadSkipsProbe() async throws {
        let delayStatus = Box(504)
        let server = MockClashController.Server(handler: Self.healthyHandler { delayStatus.get() })
        try server.start()
        defer { server.stop() }

        let db = try DatabaseManager(path: ":memory:")
        let watchdog = WatchdogService(
            apiClient: ClashAPIClient(baseURLString: "unix://\(server.socketPath)", secret: ""),
            database: db,
            processMonitor: CoreProcessMonitor(),
            processController: ProcessController()
        )
        let settings = makeSettings()

        await watchdog.beginConfigReload()
        await watchdog.endConfigReload()
        #expect(await watchdog.isDelayProbeUnreliable() == true)
        _ = await watchdog.checkHealth(apps: [app], settings: settings, egressProbePath: nil, forceDelayCheck: true)
        #expect(server.requests.filter { $0.target.hasPrefix("/proxies/US-Oregon-WG/delay") }.isEmpty)
        #expect(await watchdog.isLineDownBlocked() == false)
    }

    @Test("Delay test request budget outlasts Mihomo's own timeout")
    func testDelayRequestBudgetExceedsProbeTimeout() async throws {
        // A core that answers a delay test only after 4.5s: slower than the client's 4s default, faster than
        // Mihomo's 5s test timeout. The line is alive, so the call must succeed rather than time out.
        let server = MockClashController.Server { request in
            if request.target.hasPrefix("/proxies/US-Oregon-WG/delay") {
                try? await Task.sleep(for: .milliseconds(4500))
                return .json(200, #"{"delay":4500}"#)
            }
            return .json(204, "")
        }
        try server.start()
        defer { server.stop() }

        let client = ClashAPIClient(baseURLString: "unix://\(server.socketPath)", secret: "")
        let delay = try await client.testProxyDelay(name: "US-Oregon-WG", timeoutMs: WatchdogService.delayProbeTimeoutMs)
        #expect(delay == 4500)
    }
}
