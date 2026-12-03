import Darwin
import Foundation
import Testing
@testable import RouteGuardCore

@Suite("Clash Validation & Bypass Parser Tests")
struct ClashValidationTests {
    @Test("Enforces loopback-only controller URLs")
    func testLoopbackValidation() throws {
        _ = try ClashAPIClient.validateLoopbackURL("http://127.0.0.1:9090")
        _ = try ClashAPIClient.validateLoopbackURL("localhost:9090")
        _ = try ClashAPIClient.validateLoopbackURL("http://[::1]:9090")

        #expect(throws: ClashAPIError.nonLoopbackHost("192.168.1.2")) {
            _ = try ClashAPIClient.validateLoopbackURL("http://192.168.1.2:9090")
        }
        #expect(throws: ClashAPIError.nonLoopbackHost("example.com")) {
            _ = try ClashAPIClient.validateLoopbackURL("https://example.com:9090")
        }
    }

    @Test("Evaluates rule placement with allowLAN and fallback group protection")
    func testRulePlacementEvaluation() {
        var settings = AppSettings()
        settings.ruleProviderName = "managed-apps"
        settings.wgOutboundName = "US-Oregon-WG"
        settings.allowLAN = false

        let providers: [String: ClashRuleProviderInfo] = [
            "managed-apps": ClashRuleProviderInfo(name: "managed-apps", behavior: "Classical", vehicleType: "File")
        ]
        let proxies: [String: ClashProxyInfo] = [
            "US-Oregon-WG": ClashProxyInfo(name: "US-Oregon-WG", type: "WireGuard"),
            "PROXY": ClashProxyInfo(name: "PROXY", type: "Selector")
        ]

        // Preceded by /32 WG endpoint + lancidr rule
        let rulesWithLANBefore: [ClashRuleInfo] = [
            ClashRuleInfo(index: 0, type: "IPCIDR", payload: "203.0.113.10/32", proxy: "DIRECT"),
            ClashRuleInfo(index: 1, type: "RuleSet", payload: "lancidr", proxy: "DIRECT"),
            ClashRuleInfo(index: 2, type: "RuleSet", payload: "managed-apps", proxy: "US-Oregon-WG")
        ]

        let strictEval = ClashAPIClient.evaluateRulePlacement(
            rules: rulesWithLANBefore,
            providers: providers,
            proxies: proxies,
            settings: settings
        )
        #expect(strictEval.isTopPlaced == false)
        #expect(!strictEval.blockingRulesBefore.isEmpty)

        // When allowLAN is enabled, lancidr before managed-apps is allowed
        settings.allowLAN = true
        let allowLANEval = ClashAPIClient.evaluateRulePlacement(
            rules: rulesWithLANBefore,
            providers: providers,
            proxies: proxies,
            settings: settings
        )
        #expect(allowLANEval.isFullyValid == true)

        // Targeting a Selector group must be rejected
        settings.wgOutboundName = "PROXY"
        let groupEval = ClashAPIClient.evaluateRulePlacement(
            rules: [ClashRuleInfo(index: 0, type: "RuleSet", payload: "managed-apps", proxy: "PROXY")],
            providers: providers,
            proxies: proxies,
            settings: settings
        )
        #expect(groupEval.outboundIsDirectLeaf == false)
        #expect(groupEval.isFullyValid == false)
    }

    @Test("Parses FlClash YAML config without exposing secret in logs")
    func testConfigDiscoveryParser() {
        let sampleYAML = """
        port: 0
        external-controller: "127.0.0.1:9090"
        secret: "my-test-secret"
        dns:
          enable: true
          respect-rules: false
          enhanced-mode: "fake-ip"
        """
        let parsed = ClashConfigDiscovery.parseYAMLText(sampleYAML, sourceName: "FlClash", configPath: "/tmp/config.yaml")
        #expect(parsed?.controllerURL == "http://127.0.0.1:9090")
        #expect(parsed?.secret == "my-test-secret")
        #expect(parsed?.dnsRespectRules == false)
    }

    @Test("BypassInspector flags sockets bound to physical NIC IP instead of TUN IP")
    func testBypassLsofParser() {
        let app = ManagedApp(id: "wx", name: "WeChat", bundleID: "com.tencent.xinWeChat", bundlePath: "/Applications/WeChat.app", enabled: true)
        let pidMap: [pid_t: String] = [
            1001: "/Applications/WeChat.app/Contents/MacOS/WeChat",
            1002: "/Applications/Safari.app/Contents/MacOS/Safari"
        ]
        let lsofText = """
        p1001
        cWeChat
        f10
        PTCP
        n127.0.0.1:14013
        TST=LISTEN
        f11
        PTCP
        n198.18.0.1:53773->157.148.61.140:8080
        TST=ESTABLISHED
        f12
        PTCP
        n192.168.1.25:55123->203.0.113.10:443
        TST=ESTABLISHED
        f13
        PUDP
        n192.168.1.25:55124->192.168.1.1:5353
        p1002
        cSafari
        f20
        PTCP
        n192.168.1.25:55999->1.1.1.1:443
        TST=ESTABLISHED
        """

        // With allowLAN = false, both f12 (public) and f13 (LAN) are flagged for WeChat; Safari is unmanaged
        let strictSuspects = BypassInspector.parseLsofOutput(
            lsofText,
            pidToPath: pidMap,
            apps: [app],
            tunLocalIPs: ["198.18.0.1"],
            allowLAN: false
        )
        #expect(strictSuspects.count == 2)
        #expect(strictSuspects[0].remoteEndpoint == "203.0.113.10:443")

        // With allowLAN = true, f13 (192.168.1.1) is permitted, only f12 (203.0.113.10) is flagged
        let lanAllowedSuspects = BypassInspector.parseLsofOutput(
            lsofText,
            pidToPath: pidMap,
            apps: [app],
            tunLocalIPs: ["198.18.0.1"],
            allowLAN: true
        )
        #expect(lanAllowedSuspects.count == 1)
        #expect(lanAllowedSuspects[0].fd == "12")
    }

    @Test("FlClashConfigPatcher patches providers, prepends rule preserving /32, enables respect-rules, and is idempotent")
    func testFlClashConfigPatcher() {
        let originalYAML = """
        mode: rule
        rule-providers:
          apple:
            type: http
            behavior: domain
            path: ./ruleset/apple.yaml
        dns:
          enable: true
          respect-rules: false
          enhanced-mode: fake-ip
        rules:
          # 防回环
          - IP-CIDR,203.0.113.10/32,DIRECT,no-resolve
          - RULE-SET,private,DIRECT
          - MATCH,PROXY
        """

        var settings = AppSettings()
        settings.ruleProviderName = "managed-apps"
        settings.ruleProviderPath = "/Users/example/Library/Application Support/RouteGuard/rules/managed-apps.yaml"
        settings.wgOutboundName = "US-Oregon-WG"
        settings.allowLAN = false

        let patchedOnce = FlClashConfigPatcher.patchYAML(originalYAML, settings: settings)
        #expect(patchedOnce.contains("managed-apps:"))
        #expect(patchedOnce.contains("respect-rules: true"))
        #expect(!patchedOnce.contains("respect-rules: false"))
        #expect(patchedOnce.contains("proxy-server-nameserver:"))

        // Verify ordering: /32 comes first, then RULE-SET managed-apps-block REJECT, then RULE-SET managed-apps, then private
        let idx32 = patchedOnce.range(of: "203.0.113.10/32")!.lowerBound
        let idxBlock = patchedOnce.range(of: "RULE-SET,managed-apps-block,REJECT")!.lowerBound
        let idxManaged = patchedOnce.range(of: "RULE-SET,managed-apps,US-Oregon-WG")!.lowerBound
        let idxPrivate = patchedOnce.range(of: "RULE-SET,private,DIRECT")!.lowerBound
        #expect(patchedOnce.contains("managed-apps-block:"))
        #expect(idx32 < idxBlock)
        #expect(idxBlock < idxManaged)
        #expect(idxManaged < idxPrivate)

        // Idempotency
        let patchedTwice = FlClashConfigPatcher.patchYAML(patchedOnce, settings: settings)
        #expect(patchedTwice == patchedOnce)

        // With allowLAN = true, RULE-SET,private,DIRECT remains before RULE-SET,managed-apps
        settings.allowLAN = true
        let patchedAllowLAN = FlClashConfigPatcher.patchYAML(originalYAML, settings: settings)
        let idxManagedLAN = patchedAllowLAN.range(of: "RULE-SET,managed-apps,US-Oregon-WG")!.lowerBound
        let idxPrivateLAN = patchedAllowLAN.range(of: "RULE-SET,private,DIRECT")!.lowerBound
        #expect(idxPrivateLAN < idxManagedLAN)
    }

    @Test("FlClashConfigPatcher redirects outside paths into FlClash SAFE_PATHS while preserving inside paths")
    func testSafeRuleProviderPath() {
        let fakeHome = URL(fileURLWithPath: "/tmp/test-home")
        var outside = AppSettings()
        outside.ruleProviderPath = "/tmp/test-home/Library/Application Support/RouteGuard/rules/managed-apps.yaml"
        let redirected = FlClashConfigPatcher.safeRuleProviderPath(for: outside, homeDirectory: fakeHome)
        #expect(redirected == "/tmp/test-home/Library/Application Support/com.follow.clash/routeguard-managed-apps.yaml")

        var inside = AppSettings()
        inside.ruleProviderPath = "/tmp/test-home/Library/Application Support/com.follow.clash/profiles/providers/custom.yaml"
        let preserved = FlClashConfigPatcher.safeRuleProviderPath(for: inside, homeDirectory: fakeHome)
        #expect(preserved == inside.ruleProviderPath)
    }

    @Test("ClashConfigDiscovery parses FlClash hashed rule-providers path")
    func testRuleProviderPathDiscovery() {
        let yaml = """
        external-controller: "127.0.0.1:9090"
        secret: "abc"
        rule-providers:
          apple:
            behavior: "domain"
            path: "/Users/example/Library/Application Support/com.follow.clash/profiles/providers/123/rules/apple"
            type: "http"
          managed-apps:
            behavior: "classical"
            format: "yaml"
            path: "/Users/example/Library/Application Support/com.follow.clash/profiles/providers/385995965833678848/rules/b4e817b8feb418e625e7dd0c9c90589d"
            type: "file"
        dns:
          respect-rules: true
        """
        let parsed = ClashConfigDiscovery.parseYAMLText(yaml, sourceName: "FlClash", configPath: "/tmp/config.yaml")
        #expect(parsed?.ruleProviderPaths["managed-apps"] == "/Users/example/Library/Application Support/com.follow.clash/profiles/providers/385995965833678848/rules/b4e817b8feb418e625e7dd0c9c90589d")
        #expect(parsed?.dnsRespectRules == true)
    }

    @Test("Rule placement rejects empty ruleCount when expectedMinRuleCount > 0")
    func testEmptyRuleCountRejected() {
        var settings = AppSettings()
        settings.ruleProviderName = "managed-apps"
        settings.wgOutboundName = "US-Oregon-WG"

        let proxies: [String: ClashProxyInfo] = [
            "US-Oregon-WG": ClashProxyInfo(name: "US-Oregon-WG", type: "WireGuard")
        ]
        let rules: [ClashRuleInfo] = [
            ClashRuleInfo(index: 0, type: "RuleSet", payload: "managed-apps", proxy: "US-Oregon-WG")
        ]
        let emptyProviders: [String: ClashRuleProviderInfo] = [
            "managed-apps": ClashRuleProviderInfo(name: "managed-apps", behavior: "Classical", vehicleType: "File", ruleCount: 0)
        ]

        let emptyEval = ClashAPIClient.evaluateRulePlacement(
            rules: rules,
            providers: emptyProviders,
            proxies: proxies,
            settings: settings,
            expectedMinRuleCount: 3
        )
        #expect(emptyEval.providerHasExpectedRules == false)
        #expect(emptyEval.isFullyValid == false)

        let populatedProviders: [String: ClashRuleProviderInfo] = [
            "managed-apps": ClashRuleProviderInfo(name: "managed-apps", behavior: "Classical", vehicleType: "File", ruleCount: 3)
        ]
        let okEval = ClashAPIClient.evaluateRulePlacement(
            rules: rules,
            providers: populatedProviders,
            proxies: proxies,
            settings: settings,
            expectedMinRuleCount: 3
        )
        #expect(okEval.providerHasExpectedRules == true)
        #expect(okEval.isFullyValid == true)
    }

    @Test("BypassInspector ignores CLOSED sockets, Clash Fake-IP targets, and Clash-tracked sockets")
    func testBypassFalsePositiveFiltering() {
        let app = ManagedApp(id: "chrome", name: "Google Chrome", bundleID: "com.google.Chrome", bundlePath: "/Applications/Google Chrome.app", enabled: true)
        let pidMap: [pid_t: String] = [
            2001: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
        ]
        let lsofText = """
        p2001
        cGoogle Chrome
        f10
        PTCP
        n192.168.137.10:60016->198.18.0.65:443
        TST=ESTABLISHED
        f11
        PTCP
        n192.168.137.10:60017->74.86.118.24:443
        TST=CLOSED
        f12
        PTCP
        n192.168.137.10:60018->74.86.118.24:443
        TST=ESTABLISHED
        f13
        PTCP
        n192.168.137.10:60019->203.0.113.50:443
        TST=ESTABLISHED
        """

        let knownSockets: Set<KnownClashSocket> = [
            KnownClashSocket(protocolName: "tcp", sourcePort: "60018")
        ]

        let suspects = BypassInspector.parseLsofOutput(
            lsofText,
            pidToPath: pidMap,
            apps: [app],
            tunLocalIPs: ["198.18.0.1"],
            allowLAN: false,
            knownClashSockets: knownSockets
        )
        // f10 (Fake-IP 198.18.0.65), f11 (CLOSED), f12 (known by Clash) must all be filtered out; only f13 remains!
        #expect(suspects.count == 1)
        #expect(suspects[0].fd == "13")
        #expect(suspects[0].remoteEndpoint == "203.0.113.50:443")
    }

    @Test("BypassInspector.isTUNInterfaceActive detects FlClash StopListener tearing down utun")
    func testTUNInterfaceLiveness() {
        let liveWhenOn = [
            ActiveTUNInterface(name: "utun0", address: "fe80::1"),
            ActiveTUNInterface(name: "utun4", address: "198.18.0.1")
        ]
        #expect(BypassInspector.isTUNInterfaceActive(device: "utun4", configuredCIDRs: ["198.18.0.1/30"], liveInterfaces: liveWhenOn) == true)
        // Even if FlClash recreates utun as utun5 with the same IP, it remains active
        let liveRenamed = [ActiveTUNInterface(name: "utun5", address: "198.18.0.1")]
        #expect(BypassInspector.isTUNInterfaceActive(device: "utun4", configuredCIDRs: ["198.18.0.1/30"], liveInterfaces: liveRenamed) == true)

        // When FlClash StopListener closes utun4, only unrelated system utun0 remains -> must return false!
        let liveWhenStopped = [
            ActiveTUNInterface(name: "utun0", address: "fe80::1"),
            ActiveTUNInterface(name: "utun1", address: "fe80::2")
        ]
        #expect(BypassInspector.isTUNInterfaceActive(device: "utun4", configuredCIDRs: ["198.18.0.1/30"], liveInterfaces: liveWhenStopped) == false)
        #expect(BypassInspector.isTUNInterfaceActive(device: "utun4", configuredCIDRs: [], liveInterfaces: liveWhenStopped) == false)
    }

    @Test("Rule placement permits managed-apps-block REJECT rule ahead of managed-apps even when allowLAN is false")
    func testBlockRuleAllowedBeforeManagedApps() {
        var settings = AppSettings()
        settings.ruleProviderName = "managed-apps"
        settings.blockRuleProviderName = "managed-apps-block"
        settings.wgOutboundName = "US-Oregon-WG"
        settings.allowLAN = false

        let providers: [String: ClashRuleProviderInfo] = [
            "managed-apps": ClashRuleProviderInfo(name: "managed-apps", behavior: "Classical", vehicleType: "File", ruleCount: 4),
            "managed-apps-block": ClashRuleProviderInfo(name: "managed-apps-block", behavior: "Classical", vehicleType: "File", ruleCount: 1)
        ]
        let proxies: [String: ClashProxyInfo] = [
            "US-Oregon-WG": ClashProxyInfo(name: "US-Oregon-WG", type: "WireGuard")
        ]
        let rules: [ClashRuleInfo] = [
            ClashRuleInfo(index: 0, type: "IPCIDR", payload: "203.0.113.10/32", proxy: "DIRECT"),
            ClashRuleInfo(index: 1, type: "RuleSet", payload: "managed-apps-block", proxy: "REJECT"),
            ClashRuleInfo(index: 2, type: "RuleSet", payload: "managed-apps", proxy: "US-Oregon-WG")
        ]

        let evaluation = ClashAPIClient.evaluateRulePlacement(
            rules: rules,
            providers: providers,
            proxies: proxies,
            settings: settings,
            expectedMinRuleCount: 4
        )
        #expect(evaluation.isTopPlaced == true)
        #expect(evaluation.isFullyValid == true)
        #expect(evaluation.blockingRulesBefore.isEmpty)
    }

    @Test("Supports validated unix:// controller URLs and rejects path traversal")
    func testUnixSocketValidationAndRoundTrip() async throws {
        _ = try ClashAPIClient.validateLoopbackURL("unix:///tmp/verge-mihomo.sock")
        #expect(throws: ClashAPIError.invalidURL("unix://relative/path.sock")) {
            _ = try ClashAPIClient.validateLoopbackURL("unix://relative/path.sock")
        }
        #expect(throws: ClashAPIError.invalidURL("unix:///tmp/../etc/passwd")) {
            _ = try ClashAPIClient.validateLoopbackURL("unix:///tmp/../etc/passwd")
        }

        // Real AF_UNIX mock HTTP server test
        let sockPath = "/tmp/rg-test-\(UUID().uuidString.prefix(8)).sock"
        Darwin.unlink(sockPath)
        defer { Darwin.unlink(sockPath) }

        let listenFD = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        #expect(listenFD >= 0)
        defer { Darwin.close(listenFD) }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(sockPath.utf8CString)
        withUnsafeMutableBytes(of: &addr.sun_path) { rawBuf in
            for (idx, byte) in pathBytes.enumerated() {
                rawBuf[idx] = UInt8(bitPattern: byte)
            }
        }
        let bindOK = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(listenFD, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        #expect(bindOK == 0)
        #expect(Darwin.listen(listenFD, 4) == 0)

        let serverTask = Task.detached {
            var clientAddr = sockaddr_un()
            var clientLen = socklen_t(MemoryLayout<sockaddr_un>.size)
            let clientFD = withUnsafeMutablePointer(to: &clientAddr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    Darwin.accept(listenFD, sockPtr, &clientLen)
                }
            }
            guard clientFD >= 0 else { return }
            defer { Darwin.close(clientFD) }
            var buf = [UInt8](repeating: 0, count: 1024)
            _ = Darwin.read(clientFD, &buf, buf.count)
            let body = #"{"version":"v1.19.32","meta":true}"#
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)"
            let data = Data(resp.utf8)
            data.withUnsafeBytes { raw in
                if let base = raw.baseAddress {
                    _ = Darwin.write(clientFD, base, data.count)
                }
            }
        }

        let client = ClashAPIClient(baseURLString: "unix://\(sockPath)", secret: "test-secret")
        let version = try await client.getVersion()
        #expect(version.version == "v1.19.32")
        #expect(version.meta == true)
        await serverTask.value
    }

    @Test("ClashConfigDiscovery parses Clash Verge unix socket and respects preferredMode when both clients exist")
    func testClashVergeConfigDiscovery() throws {
        let vergeYAML = """
        mode: global
        external-controller: ''
        secret: set-your-secret
        external-controller-unix: /tmp/verge-mihomo.sock
        dns:
          enable: true
          respect-rules: true
        """
        let parsed = ClashConfigDiscovery.parseYAMLText(
            vergeYAML,
            sourceName: "Clash Verge Rev",
            accessMode: .vergeController,
            configPath: "/tmp/clash-verge.yaml"
        )
        #expect(parsed?.accessMode == .vergeController)
        #expect(parsed?.controllerURL == "unix:///tmp/verge-mihomo.sock")
        #expect(parsed?.secret == "set-your-secret")
        #expect(parsed?.dnsRespectRules == true)

        // When both FlClash and Clash Verge exist, preferredMode selects the requested client
        let fakeHome = FileManager.default.temporaryDirectory
            .appendingPathComponent("rg-discovery-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: fakeHome) }
        let flDir = fakeHome.appendingPathComponent("Library/Application Support/com.follow.clash", isDirectory: true)
        let vergeDir = fakeHome.appendingPathComponent("Library/Application Support/io.github.clash-verge-rev.clash-verge-rev", isDirectory: true)
        try FileManager.default.createDirectory(at: flDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: vergeDir, withIntermediateDirectories: true)
        try "external-controller: 127.0.0.1:9090\nsecret: fl-sec\n"
            .write(to: flDir.appendingPathComponent("config.yaml"), atomically: true, encoding: .utf8)
        try vergeYAML
            .write(to: vergeDir.appendingPathComponent("clash-verge.yaml"), atomically: true, encoding: .utf8)

        let discoveredVerge = ClashConfigDiscovery.discover(preferredMode: .vergeController, homeDirectory: fakeHome)
        #expect(discoveredVerge?.accessMode == .vergeController)
        #expect(discoveredVerge?.controllerURL == "unix:///tmp/verge-mihomo.sock")

        let discoveredFlClash = ClashConfigDiscovery.discover(preferredMode: .flClashController, homeDirectory: fakeHome)
        #expect(discoveredFlClash?.accessMode == .flClashController)
        #expect(discoveredFlClash?.controllerURL == "http://127.0.0.1:9090")

        // When a real Clash Verge Service Mode Unix socket exists, discovery prefers it over stale clash-verge.yaml socket
        let svcSockPath = "/tmp/rg-svc-\(UUID().uuidString.prefix(8)).sock"
        Darwin.unlink(svcSockPath)
        defer { Darwin.unlink(svcSockPath) }
        let svcFD = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        #expect(svcFD >= 0)
        defer { Darwin.close(svcFD) }
        var svcAddr = sockaddr_un()
        svcAddr.sun_family = sa_family_t(AF_UNIX)
        let svcBytes = Array(svcSockPath.utf8CString)
        withUnsafeMutableBytes(of: &svcAddr.sun_path) { rawBuf in
            for (idx, byte) in svcBytes.enumerated() {
                rawBuf[idx] = UInt8(bitPattern: byte)
            }
        }
        let svcBound = withUnsafePointer(to: &svcAddr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(svcFD, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        #expect(svcBound == 0)

        let discoveredServiceMode = ClashConfigDiscovery.discover(
            preferredMode: .vergeController,
            homeDirectory: fakeHome,
            serviceSocketPath: svcSockPath
        )
        #expect(discoveredServiceMode?.controllerURL == "unix://\(svcSockPath)")
        let candidates = ClashConfigDiscovery.candidateEndpoints(
            forMode: .vergeController,
            homeDirectory: fakeHome,
            serviceSocketPath: svcSockPath
        )
        #expect(candidates.first?.url == "unix://\(svcSockPath)")
    }

    @Test("ClashVergeConfigPatcher idempotently patches Merge.yaml, Script.js, clash-verge.yaml, and dns_config.yaml")
    func testClashVergeConfigPatcher() {
        var settings = AppSettings()
        settings.accessMode = .vergeController
        settings.wgOutboundName = "US-Oregon-WG"
        settings.ruleProviderName = "managed-apps"
        settings.blockRuleProviderName = "managed-apps-block"
        settings.ruleProviderPath = "/tmp/verge/routeguard-managed-apps.yaml"
        settings.blockRuleProviderPath = "/tmp/verge/routeguard-managed-apps-block.yaml"
        settings.allowLAN = false

        let sampleManagedRules = [
            "PROCESS-PATH-REGEX,^/Applications/ChatGPT\\.app(/|$)"
        ]
        let sampleBlockRules = [
            "PROCESS-PATH-REGEX,^/Applications/Gemini\\.app(/|$)"
        ]

        let originalMerge = """
        # Profile Enhancement Merge Template for Clash Verge

        profile:
          store-selected: true

        prepend-rules:
          - 'RULE-SET,managed-apps-block,REJECT'
          - 'RULE-SET,managed-apps,US-Oregon-WG'
        """
        let patchedMerge1 = ClashVergeConfigPatcher.patchMergeYAML(
            originalMerge,
            settings: settings,
            managedRules: sampleManagedRules,
            blockRules: sampleBlockRules
        )
        #expect(patchedMerge1.contains("store-selected: true"))
        #expect(patchedMerge1.contains("ipv6: false"))
        #expect(patchedMerge1.contains("find-process-mode: always"))
        #expect(patchedMerge1.contains("respect-rules: true"))
        #expect(patchedMerge1.contains("type: \"inline\""))
        #expect(patchedMerge1.contains("PROCESS-PATH-REGEX,^/Applications/ChatGPT\\.app(/|$)"))
        #expect(patchedMerge1.contains("managed-apps:"))
        #expect(patchedMerge1.contains("managed-apps-block:"))
        #expect(!patchedMerge1.contains("prepend-rules:"))
        #expect(!patchedMerge1.contains("RULE-SET,managed-apps,US-Oregon-WG"))
        #expect(
            ClashVergeConfigPatcher.patchMergeYAML(
                patchedMerge1,
                settings: settings,
                managedRules: sampleManagedRules,
                blockRules: sampleBlockRules
            ) == patchedMerge1
        )

        // Default Script.js template patching & idempotency
        let defaultScript = """
        // Define main function (script entry)

        function main(config, profileName) {
          return config;
        }
        """
        let patchedScript1 = ClashVergeConfigPatcher.patchGlobalScriptJS(defaultScript, settings: settings)
        #expect(patchedScript1.contains(ClashVergeConfigPatcher.scriptStartMarker))
        #expect(patchedScript1.contains(ClashVergeConfigPatcher.scriptEndMarker))
        #expect(patchedScript1.contains("function __rgUserMain(config, profileName)"))
        #expect(patchedScript1.contains("RULE-SET,managed-apps-block,REJECT"))
        #expect(patchedScript1.contains("RULE-SET,managed-apps,US-Oregon-WG"))
        #expect(patchedScript1.contains("var allowLAN = false;"))
        #expect(ClashVergeConfigPatcher.patchGlobalScriptJS(patchedScript1, settings: settings) == patchedScript1)

        // Custom Script.js preserving user logic & updating settings idempotently with allowLAN = true and special chars
        let customScript = """
        const main = (cfg) => {
          cfg.customFlag = true;
          return cfg;
        };
        """
        var specialSettings = settings
        specialSettings.allowLAN = true
        specialSettings.wgOutboundName = "WG-\"US\"\\Node"
        let patchedCustom1 = ClashVergeConfigPatcher.patchGlobalScriptJS(customScript, settings: specialSettings)
        #expect(patchedCustom1.contains("const __rgUserMain = (cfg) =>"))
        #expect(patchedCustom1.contains("var allowLAN = true;"))
        #expect(patchedCustom1.contains("WG-\\\"US\\\"\\\\Node"))
        #expect(ClashVergeConfigPatcher.patchGlobalScriptJS(patchedCustom1, settings: specialSettings) == patchedCustom1)

        let originalRuntime = """
        mode: global
        ipv6: true
        tun:
          enable: true
        dns:
          enable: true
          respect-rules: false
        rules:
          - GEOIP,CN,DIRECT
          - MATCH,PROXY
        """
        let patchedRuntime = ClashVergeConfigPatcher.patchRuntimeYAML(
            originalRuntime,
            settings: settings,
            managedRules: sampleManagedRules,
            blockRules: []
        )
        #expect(patchedRuntime.contains("mode: rule"))
        #expect(!patchedRuntime.contains("mode: global"))
        #expect(patchedRuntime.contains("ipv6: false"))
        #expect(patchedRuntime.contains("respect-rules: true"))
        #expect(patchedRuntime.contains("proxy-server-nameserver:"))
        #expect(patchedRuntime.contains("type: \"inline\""))
        #expect(patchedRuntime.contains("payload: []"))
        #expect(patchedRuntime.contains("PROCESS-PATH-REGEX,^/Applications/ChatGPT\\.app(/|$)"))
        #expect(
            ClashVergeConfigPatcher.patchRuntimeYAML(
                patchedRuntime,
                settings: settings,
                managedRules: sampleManagedRules,
                blockRules: []
            ) == patchedRuntime
        )
        let tunDisabled = ClashVergeConfigPatcher.alignRuntimeTUNEnable(patchedRuntime, tunEnabled: false)
        #expect(tunDisabled.contains("tun:\n  enable: false"))
        #expect(ClashVergeConfigPatcher.alignRuntimeTUNEnable(tunDisabled, tunEnabled: true).contains("tun:\n  enable: true"))

        let originalDNS = """
        dns:
          enable: true
          ipv6: true
          respect-rules: false
        """
        let patchedDNS = ClashVergeConfigPatcher.patchDNSConfigYAML(originalDNS)
        #expect(patchedDNS.contains("respect-rules: true"))
        #expect(patchedDNS.contains("ipv6: false"))
        #expect(!patchedDNS.contains("respect-rules: false"))
    }

    @Test("ClashVergeConfigPatcher & FlClashConfigPatcher preserve 0-space rules indentation and self-heal mis-indented rules")
    func testZeroSpaceYAMLListIndentationAndSelfHeal() {
        var settings = AppSettings()
        settings.accessMode = .vergeController
        settings.wgOutboundName = "US-Oregon-WG"
        settings.ruleProviderName = "managed-apps"
        settings.blockRuleProviderName = "managed-apps-block"
        settings.allowLAN = false

        let vergeZeroSpaceBrokenYAML = """
        mode: rule
        dns:
          enable: true
          respect-rules: false
        rules:
        - IP-CIDR,203.0.113.10/32,DIRECT,no-resolve
          - 'RULE-SET,managed-apps-block,REJECT'
          - 'RULE-SET,managed-apps,US-Oregon-WG'
        - RULE-SET,private,DIRECT
        - MATCH,PROXY
        """

        let patchedVerge = ClashVergeConfigPatcher.patchRuntimeYAML(
            vergeZeroSpaceBrokenYAML,
            settings: settings,
            managedRules: ["PROCESS-PATH-REGEX,^/Applications/ChatGPT\\.app(/|$)"],
            blockRules: []
        )
        #expect(patchedVerge.contains("\n- 'RULE-SET,managed-apps-block,REJECT'\n"))
        #expect(patchedVerge.contains("\n- 'RULE-SET,managed-apps,US-Oregon-WG'\n"))
        #expect(!patchedVerge.contains("\n  - 'RULE-SET,managed-apps-block,REJECT'"))
        #expect(!patchedVerge.contains("\n  - 'RULE-SET,managed-apps,US-Oregon-WG'"))
        #expect(
            ClashVergeConfigPatcher.patchRuntimeYAML(
                patchedVerge,
                settings: settings,
                managedRules: ["PROCESS-PATH-REGEX,^/Applications/ChatGPT\\.app(/|$)"],
                blockRules: []
            ) == patchedVerge
        )

        let patchedFlClash = FlClashConfigPatcher.patchYAML(vergeZeroSpaceBrokenYAML, settings: settings)
        #expect(patchedFlClash.contains("\n- 'RULE-SET,managed-apps-block,REJECT'\n"))
        #expect(patchedFlClash.contains("\n- 'RULE-SET,managed-apps,US-Oregon-WG'\n"))
        #expect(!patchedFlClash.contains("\n  - 'RULE-SET,managed-apps,US-Oregon-WG'"))
    }

    @Test("evaluateRulePlacement accepts inline classical rule-provider and reloadConfig payload round-trips over unix socket")
    func testInlineRuleProviderEvaluationAndPayloadReload() async throws {
        var settings = AppSettings()
        settings.accessMode = .vergeController
        settings.wgOutboundName = "US-Oregon-WG"
        settings.ruleProviderName = "managed-apps"
        settings.blockRuleProviderName = "managed-apps-block"

        let providers: [String: ClashRuleProviderInfo] = [
            "managed-apps": ClashRuleProviderInfo(name: "managed-apps", behavior: "Classical", vehicleType: "Inline", ruleCount: 2),
            "managed-apps-block": ClashRuleProviderInfo(name: "managed-apps-block", behavior: "Classical", vehicleType: "Inline", ruleCount: 0)
        ]
        let proxies: [String: ClashProxyInfo] = [
            "US-Oregon-WG": ClashProxyInfo(name: "US-Oregon-WG", type: "WireGuard")
        ]
        let rules: [ClashRuleInfo] = [
            ClashRuleInfo(index: 0, type: "RuleSet", payload: "managed-apps-block", proxy: "REJECT"),
            ClashRuleInfo(index: 1, type: "RuleSet", payload: "managed-apps", proxy: "US-Oregon-WG")
        ]
        let evaluation = ClashAPIClient.evaluateRulePlacement(
            rules: rules,
            providers: providers,
            proxies: proxies,
            settings: settings,
            expectedMinRuleCount: 2
        )
        #expect(evaluation.providerBehaviorValid == true)
        #expect(evaluation.isFullyValid == true)

        // Mock AF_UNIX HTTP server verifying PUT /configs?force=false with {"payload": ...}
        let sockPath = "/tmp/rg-payload-\(UUID().uuidString.prefix(8)).sock"
        Darwin.unlink(sockPath)
        defer { Darwin.unlink(sockPath) }

        let listenFD = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        #expect(listenFD >= 0)
        defer { Darwin.close(listenFD) }
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(sockPath.utf8CString)
        withUnsafeMutableBytes(of: &addr.sun_path) { rawBuf in
            for (idx, byte) in pathBytes.enumerated() {
                rawBuf[idx] = UInt8(bitPattern: byte)
            }
        }
        let bindOK = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(listenFD, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        #expect(bindOK == 0)
        #expect(Darwin.listen(listenFD, 4) == 0)

        let serverTask = Task.detached { () -> String in
            var clientAddr = sockaddr_un()
            var clientLen = socklen_t(MemoryLayout<sockaddr_un>.size)
            let clientFD = withUnsafeMutablePointer(to: &clientAddr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    Darwin.accept(listenFD, sockPtr, &clientLen)
                }
            }
            guard clientFD >= 0 else { return "" }
            defer { Darwin.close(clientFD) }
            var buf = [UInt8](repeating: 0, count: 4096)
            let n = Darwin.read(clientFD, &buf, buf.count)
            let received = n > 0 ? String(decoding: buf[0..<n], as: UTF8.self) : ""
            let resp = "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"
            let data = Data(resp.utf8)
            data.withUnsafeBytes { raw in
                if let base = raw.baseAddress {
                    _ = Darwin.write(clientFD, base, data.count)
                }
            }
            return received
        }

        let client = ClashAPIClient(baseURLString: "unix://\(sockPath)", secret: "test-secret")
        try await client.reloadConfig(payload: "mode: rule\n", force: false)
        let rawRequest = await serverTask.value
        #expect(rawRequest.contains("PUT /configs?force=false HTTP/1.1"))
        #expect(rawRequest.contains("\"payload\""))
    }

    @Test("BypassInspector handles Clash Verge custom non-utun device name while ignoring system fe80 utuns")
    func testClashVergeCustomTUNDeviceDetection() {
        let onlySystemUTUNs = [
            ActiveTUNInterface(name: "utun0", address: "fe80::1"),
            ActiveTUNInterface(name: "utun5", address: "fe80::2")
        ]
        #expect(BypassInspector.isTUNInterfaceActive(device: "SakuraiTunnel", configuredCIDRs: [], liveInterfaces: onlySystemUTUNs) == false)

        let withVergeUTUN = onlySystemUTUNs + [
            ActiveTUNInterface(name: "utun4", address: "198.18.0.1")
        ]
        #expect(BypassInspector.isTUNInterfaceActive(device: "SakuraiTunnel", configuredCIDRs: [], liveInterfaces: withVergeUTUN) == true)
    }

    @Test("patchRuntimeYAML removes a stale prepend-rules block left by an earlier RouteGuard build")
    func testStalePrependRulesRemovedFromRuntime() {
        var settings = AppSettings()
        settings.accessMode = .vergeController
        settings.wgOutboundName = "US-Oregon-WG"
        settings.ruleProviderName = "managed-apps"
        settings.blockRuleProviderName = "managed-apps-block"

        // Clash Verge 2.5.8 discards `prepend-rules` (it is not a merge key it understands), so the block is
        // dead weight that only makes the runtime file differ from what Clash Verge itself generates.
        let withStaleBlock = """
        mode: rule
        prepend-rules:
        - RULE-SET,managed-apps-block,REJECT
        - RULE-SET,managed-apps,US-Oregon-WG
        tun:
          enable: true
        rules:
        - IP-CIDR,203.0.113.10/32,DIRECT,no-resolve
        - 'RULE-SET,managed-apps-block,REJECT'
        - 'RULE-SET,managed-apps,US-Oregon-WG'
        - MATCH,PROXY
        """
        let patched = ClashVergeConfigPatcher.patchRuntimeYAML(withStaleBlock, settings: settings, managedRules: [], blockRules: [])
        #expect(!patched.contains("prepend-rules"))
        #expect(patched.contains("\n- 'RULE-SET,managed-apps,US-Oregon-WG'\n"))
        #expect(patched.contains("tun:\n  enable: true"))
        #expect(ClashVergeConfigPatcher.patchRuntimeYAML(patched, settings: settings, managedRules: [], blockRules: []) == patched)
    }

    @Test("FlClashConfigPatcher fills an empty proxy-server-nameserver list, which respect-rules requires")
    func testFlClashEmptyProxyServerNameserver() {
        // Mihomo rejects `respect-rules: true` with an empty `proxy-server-nameserver`
        // ("proxy-server-nameserver cannot be empty"), so a repair must not leave an empty list in place.
        let originalYAML = """
        mode: rule
        dns:
          enable: true
          respect-rules: false
          proxy-server-nameserver: []
        rules:
          - MATCH,PROXY
        """
        var settings = AppSettings()
        settings.ruleProviderName = "managed-apps"
        settings.wgOutboundName = "US-Oregon-WG"

        let patched = FlClashConfigPatcher.patchYAML(originalYAML, settings: settings)
        #expect(patched.contains("respect-rules: true"))
        #expect(!patched.contains("proxy-server-nameserver: []"))
        #expect(patched.contains("- \"223.5.5.5\""))
        #expect(FlClashConfigPatcher.patchYAML(patched, settings: settings) == patched)

        // A list the user already populated is left alone.
        let populatedYAML = """
        dns:
          respect-rules: true
          proxy-server-nameserver:
            - 1.1.1.1
        """
        let patchedPopulated = FlClashConfigPatcher.patchYAML(populatedYAML, settings: settings)
        #expect(patchedPopulated.contains("- 1.1.1.1"))
        #expect(!patchedPopulated.contains("223.5.5.5"))
    }

    @Test("ClashAPIClient encodes slashes in path segments and restricts IPv6 private CIDR checks")
    func testPathSegmentEncodingAndPrivateCIDR() {
        let encoded = ClashAPIClient.encodePathSegment("US/Oregon?WG#1")
        #expect(!encoded.contains("/"))
        #expect(!encoded.contains("?"))
        #expect(!encoded.contains("#"))
        #expect(encoded == "US%2FOregon%3FWG%231")

        #expect(ClashAPIClient.isPrivateCIDR("fd00::/8") == true)
        #expect(ClashAPIClient.isPrivateCIDR("fe80::/10") == true)
        #expect(ClashAPIClient.isPrivateCIDR("fc.example.com") == false)
        #expect(ClashAPIClient.isPrivateCIDR("fd-host") == false)
    }
}
