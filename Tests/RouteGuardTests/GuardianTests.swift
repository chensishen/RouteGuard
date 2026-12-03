import Foundation
import Testing
@testable import RouteGuardCore

@Suite("Guardian Route & Decision Tests")
struct GuardianTests {
    private static func parseIPv4CIDR(_ cidr: String) -> (start: UInt32, end: UInt32, prefix: Int)? {
        let parts = cidr.split(separator: "/")
        guard parts.count == 2, let prefix = Int(parts[1]), (0...32).contains(prefix) else { return nil }
        let octets = parts[0].split(separator: ".").compactMap { UInt32($0) }
        guard octets.count == 4, octets.allSatisfy({ $0 <= 255 }) else { return nil }
        let ip = (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]
        let mask: UInt32 = prefix == 0 ? 0 : (UInt32.max << (32 - prefix))
        let start = ip & mask
        let end = start | ~mask
        return (start, end, prefix)
    }

    @Test("Guardian 16 IPv4 split routes have zero collision with FlClash routes and cover 1.0.0.0–255.255.255.255")
    func testIPv4SplitRoutesCoverageAndNonCollision() {
        let flClashRoutes: Set<String> = [
            "1.0.0.0/8", "2.0.0.0/7", "4.0.0.0/6", "8.0.0.0/5",
            "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/2", "128.0.0.0/1"
        ]
        let guardianRoutes = Set(GuardianRouteTable.ipv4OverrideRoutes)
        #expect(guardianRoutes.count == 16)
        #expect(guardianRoutes.isDisjoint(with: flClashRoutes))
        #expect(Set(GuardianRouteTable.ipv4UnderlayRoutes).isDisjoint(with: flClashRoutes))

        let ranges = GuardianRouteTable.ipv4OverrideRoutes.compactMap(Self.parseIPv4CIDR)
            .sorted { $0.start < $1.start }
        #expect(ranges.count == 16)

        // Exact contiguous coverage from 1.0.0.0 to 255.255.255.255 (excluding 0.0.0.0/8)
        #expect(ranges.first?.start == 0x0100_0000)
        #expect(ranges.last?.end == 0xFFFF_FFFF)
        for i in 0..<(ranges.count - 1) {
            #expect(ranges[i].end + 1 == ranges[i + 1].start)
        }

        // Every Guardian split route is strictly more specific than its containing FlClash route
        let flClashParsed = flClashRoutes.compactMap(Self.parseIPv4CIDR)
        for g in ranges {
            let parent = flClashParsed.first { $0.start <= g.start && $0.end >= g.end }
            #expect(parent != nil)
            if let parent {
                #expect(g.prefix == parent.prefix + 1)
            }
        }

        // Critical macOS local routes remain more specific than Guardian's covering route
        let loopback = Self.parseIPv4CIDR("127.0.0.0/8")!
        let lan = Self.parseIPv4CIDR("192.168.137.0/24")!
        let linkLocal = Self.parseIPv4CIDR("169.254.0.0/16")!
        let multicast = Self.parseIPv4CIDR("224.0.0.0/4")!
        for special in [loopback, lan, linkLocal, multicast] {
            let covering = ranges.first { $0.start <= special.start && $0.end >= special.end }
            #expect(covering != nil)
            if let covering {
                #expect(special.prefix > covering.prefix)
            }
        }
    }

    @Test("GuardianDecisionEngine yields only when VPN TUN, Rule mode, and top rules are all healthy")
    func testGuardianDecisions() {
        let pausedMaster = GuardianDecisionEngine.evaluate(
            GuardianEvaluationInput(
                masterEnabled: false,
                enabledAppCount: 3,
                vpnCoreReachable: false,
                vpnTUNActive: false,
                vpnRuleModeActive: false,
                vpnRulesHealthy: false
            )
        )
        #expect(pausedMaster.mode == .paused)
        #expect(pausedMaster.shouldEngageOverrideRoutes == false)
        #expect(pausedMaster.shouldKeepUnderlayRoute == false)

        let vpnOff = GuardianDecisionEngine.evaluate(
            GuardianEvaluationInput(
                masterEnabled: true,
                enabledAppCount: 3,
                vpnCoreReachable: true,
                vpnTUNActive: false,
                vpnRuleModeActive: true,
                vpnRulesHealthy: false
            )
        )
        #expect(vpnOff.mode == .blocking)
        #expect(vpnOff.shouldEngageOverrideRoutes == true)

        let vpnNotStarted = GuardianDecisionEngine.evaluate(
            GuardianEvaluationInput(
                masterEnabled: true,
                enabledAppCount: 3,
                vpnCoreReachable: false,
                vpnTUNActive: false,
                vpnRuleModeActive: false,
                vpnRulesHealthy: false
            )
        )
        #expect(vpnNotStarted.mode == .blocking)
        #expect(vpnNotStarted.shouldEngageOverrideRoutes == true)

        let vpnDirectMode = GuardianDecisionEngine.evaluate(
            GuardianEvaluationInput(
                masterEnabled: true,
                enabledAppCount: 3,
                vpnCoreReachable: true,
                vpnTUNActive: true,
                vpnRuleModeActive: false,
                vpnRulesHealthy: true
            )
        )
        #expect(vpnDirectMode.mode == .blocking)
        #expect(vpnDirectMode.shouldEngageOverrideRoutes == true)

        let vpnHealthy = GuardianDecisionEngine.evaluate(
            GuardianEvaluationInput(
                masterEnabled: true,
                enabledAppCount: 3,
                vpnCoreReachable: true,
                vpnTUNActive: true,
                vpnRuleModeActive: true,
                vpnRulesHealthy: true
            )
        )
        #expect(vpnHealthy.mode == .yieldedToVPN)
        #expect(vpnHealthy.shouldEngageOverrideRoutes == false)
        #expect(vpnHealthy.shouldKeepUnderlayRoute == true)
    }

    @Test("GuardianConfig.sanitized enforces loopback URL and drops unsafe/system paths")
    func testGuardianConfigSanitization() {
        let dirty = GuardianConfig(
            masterEnabled: true,
            lineEnabled: true,
            allowLAN: false,
            clashAPIURL: "http://192.168.1.99:9090",
            clashSecret: "abc\n",
            wgOutboundName: "US-Oregon-WG",
            managedApps: [
                GuardianAppEntry(id: "1", name: "Chrome", bundleID: "com.google.Chrome", bundlePath: "/Applications/Google Chrome.app"),
                GuardianAppEntry(id: "2", name: "FlClash", bundleID: "com.follow.clash", bundlePath: "/Applications/FlClash.app"),
                GuardianAppEntry(id: "3", name: "Injected", bundleID: "bad", bundlePath: "/Applications/Bad.app\n- MATCH,DIRECT")
            ]
        )

        let clean = dirty.sanitized()
        #expect(clean.clashAPIURL == "http://127.0.0.1:9090")
        #expect(clean.clashSecret == "abc")
        #expect(clean.managedApps.count == 1)
        #expect(clean.managedApps.first?.bundlePath == "/Applications/Google Chrome.app")

        let mihomoYAML = GuardianConfigGenerator.generateMihomoYAML(secret: "s3cr3t", allowLAN: false, tunEnabled: true)
        #expect(mihomoYAML.contains("enable: true"))
        #expect(mihomoYAML.contains("stack: gvisor"))
        #expect(mihomoYAML.contains("auto-route: false"))
        #expect(mihomoYAML.contains("auto-detect-interface: true"))
        #expect(mihomoYAML.contains("dns-mode: disabled"))
        #expect(mihomoYAML.contains("dns-hijack: []"))
        #expect(mihomoYAML.contains("dns:\n  enable: false"))
        #expect(mihomoYAML.contains("fake-ip-range: \"\(GuardianConstants.guardianFakeIPRangeForTUN)\""))
        #expect(mihomoYAML.contains(GuardianConstants.guardianIPv4CIDR))
        #expect(mihomoYAML.contains("RULE-SET,managed-apps,REJECT"))
        // Unmanaged apps keep normal internet, so the fallback stays DIRECT; a selected app must be caught
        // by the managed-apps rule set instead (matched by path and by process name).
        #expect(mihomoYAML.contains("MATCH,DIRECT"))
        // The VPN client is allowed by path and by name so it can be turned back on.
        #expect(mihomoYAML.contains("PROCESS-NAME,verge-mihomo,DIRECT"))
        #expect(mihomoYAML.contains("Clash Verge"))
        #expect(mihomoYAML.contains("clash-verge-service"))
        #expect(mihomoYAML.contains("clash-verge-rev"))

        // The managed-apps rule set matches each app by path AND by process name (name survives when the
        // full path cannot be resolved for a socket).
        let managedYAML = GuardianConfigGenerator.generateManagedAppsYAML(config: clean)
        #expect(managedYAML.contains("PROCESS-PATH-REGEX,^/Applications/Google Chrome\\.app(/|$)"))
        #expect(managedYAML.contains("PROCESS-NAME-REGEX,^Google Chrome( |$)"))
        #expect(GuardianConfigGenerator.processNamePrefix(forBundlePath: "/Applications/Google Chrome.app") == "Google Chrome")
        #expect(GuardianConfigGenerator.processNamePrefix(forBundlePath: "/Applications/ChatGPT.app") == "ChatGPT")

        let req = GuardianIPCRequest(op: "shutdown")
        let encodedReq = try! JSONEncoder().encode(req)
        let decodedReq = try! JSONDecoder().decode(GuardianIPCRequest.self, from: encodedReq)
        #expect(decodedReq.op == "shutdown")

        let idleYAML = GuardianConfigGenerator.generateMihomoYAML(secret: "s3cr3t", allowLAN: false, tunEnabled: false)
        #expect(idleYAML.contains("tun:\n  enable: false"))

        let vergeUnixConfig = GuardianConfig(clashAPIURL: "unix:///tmp/verge-mihomo.sock").sanitized()
        #expect(vergeUnixConfig.clashAPIURL == "unix:///tmp/verge-mihomo.sock")

        let rulesYAML = GuardianConfigGenerator.generateManagedAppsYAML(config: clean)
        #expect(rulesYAML.contains("PROCESS-PATH-REGEX,^/Applications/Google Chrome\\.app(/|$)"))
        #expect(!rulesYAML.contains("FlClash"))
    }

    @Test("BypassInspector ignores Guardian TUN IPs when detecting FlClash TUN")
    func testBypassInspectorIgnoresGuardianTUN() {
        let onlyGuardian = [
            ActiveTUNInterface(name: "utun9", address: GuardianConstants.guardianIPv4),
            ActiveTUNInterface(name: "utun9", address: GuardianConstants.guardianIPv6)
        ]
        #expect(
            BypassInspector.isTUNInterfaceActive(
                device: nil,
                configuredCIDRs: [],
                liveInterfaces: onlyGuardian
            ) == false
        )

        let withFlClash = onlyGuardian + [
            ActiveTUNInterface(name: "utun4", address: "198.18.0.1")
        ]
        #expect(
            BypassInspector.isTUNInterfaceActive(
                device: "FlClash",
                configuredCIDRs: ["198.18.0.1/30"],
                liveInterfaces: withFlClash
            ) == true
        )
    }

    @Test("DNS cache is flushed whenever an app is released, including while the VPN is up")
    func testDNSFlushOnRelease() {
        // The reported bug: with the VPN on, the Guardian is yielded (never blocking, no Mihomo TUN), so
        // turning an app's control switch off used to skip the flush and leave stale 198.18.x.x Fake-IPs
        // in the system resolver. Releasing must flush regardless of the Guardian's mode.
        #expect(GuardianDecisionEngine.shouldFlushDNSCacheOnConfigChange(
            appWasDisabled: true, masterDisabled: false, wasBlocking: false
        ) == true)
        #expect(GuardianDecisionEngine.shouldFlushDNSCacheOnConfigChange(
            appWasDisabled: false, masterDisabled: true, wasBlocking: false
        ) == true)
        #expect(GuardianDecisionEngine.shouldFlushDNSCacheOnConfigChange(
            appWasDisabled: false, masterDisabled: false, wasBlocking: true
        ) == true)

        // Adding an app or changing nothing must not flush: it is a system-wide resolver reset.
        #expect(GuardianDecisionEngine.shouldFlushDNSCacheOnConfigChange(
            appWasDisabled: false, masterDisabled: false, wasBlocking: false
        ) == false)
    }

    @Test("AppSettings defaults onCoreDown to blockNetwork")
    func testDefaultCoreDownAction() {
        let settings = AppSettings()
        #expect(settings.onCoreDown == .blockNetwork)
    }

    @Test("CoreProcessMonitor excludes embedded Guardian mihomo and ProcessController protects RouteGuard paths")
    func testEmbeddedGuardianExclusionAndSelfProtection() {
        #expect(CoreProcessMonitor.isEmbeddedGuardianMihomoPath(GuardianConstants.embeddedMihomoPath) == true)
        #expect(CoreProcessMonitor.isEmbeddedGuardianMihomoPath("/Applications/RouteGuard.app/Contents/Helpers/mihomo") == true)
        #expect(CoreProcessMonitor.isEmbeddedGuardianMihomoPath("/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo") == false)
        #expect(CoreProcessMonitor.isEmbeddedGuardianMihomoPath("/opt/homebrew/bin/mihomo") == false)

        #expect(ProcessController.isProtectedSystemOrClashPath("/Library/Application Support/RouteGuard/embedded/RouteGuardDaemon") == true)
        #expect(ProcessController.isProtectedSystemOrClashPath("/Library/Application Support/clash-verge-service/cores/verge-mihomo") == true)
        #expect(ProcessController.isProtectedSystemOrClashPath("/Applications/Google Chrome.app") == false)
    }

    @Test("AppBundleEnvironment detects DMG, AppTranslocation, Applications, and CLI launches")
    func testAppBundleEnvironmentDetection() {
        let dmgLaunch = AppBundleEnvironment(bundlePath: "/Volumes/RouteGuard/RouteGuard.app")
        #expect(dmgLaunch.isAppBundle == true)
        #expect(dmgLaunch.isRunningFromDiskImage == true)
        #expect(dmgLaunch.requiresRelocationToApplications == true)

        let translocated = AppBundleEnvironment(bundlePath: "/private/var/folders/xx/AppTranslocation/ABC/d/RouteGuard.app")
        #expect(translocated.isAppTranslocated == true)
        #expect(translocated.requiresRelocationToApplications == true)

        let installed = AppBundleEnvironment(bundlePath: "/Applications/RouteGuard.app")
        #expect(installed.isAppBundle == true)
        #expect(installed.isInApplicationsFolder == true)
        #expect(installed.requiresRelocationToApplications == false)

        let unbundled = AppBundleEnvironment(bundlePath: "/Users/dev/project/.build/release")
        #expect(unbundled.isAppBundle == false)
        #expect(unbundled.requiresRelocationToApplications == false)

        // Launched by double-click from a build output folder: a real, persistent path, so nothing is gated.
        let fromDist = AppBundleEnvironment(bundlePath: "/Users/dev/project/dist/RouteGuard.app")
        #expect(fromDist.isAppBundle == true)
        #expect(fromDist.isRunningFromDiskImage == false)
        #expect(fromDist.requiresRelocationToApplications == false)
    }
}
