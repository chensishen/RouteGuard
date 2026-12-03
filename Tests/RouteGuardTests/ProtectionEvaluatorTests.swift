import Darwin
import Foundation
import Testing
@testable import RouteGuardCore

@Suite("ProtectionEvaluator Tests")
struct ProtectionEvaluatorTests {
    @Test("Requires two consecutive unreachable failures before triggering coreDown")
    func testUnreachableThreshold() {
        let singleFailure = ProtectionSnapshot(
            coreReachable: false,
            consecutiveUnreachable: 1,
            tunEnabled: true,
            ruleValid: true,
            armed: true
        )
        #expect(ProtectionEvaluator.lostReason(singleFailure) == nil)

        let twoFailures = ProtectionSnapshot(
            coreReachable: false,
            consecutiveUnreachable: 2,
            tunEnabled: true,
            ruleValid: true,
            armed: true
        )
        let reason = ProtectionEvaluator.lostReason(twoFailures)
        #expect(reason?.type == .coreDown)
    }

    @Test("Triggers tunOff immediately when TUN is disabled")
    func testTunDisabled() {
        let tunOff = ProtectionSnapshot(
            coreReachable: true,
            consecutiveUnreachable: 0,
            tunEnabled: false,
            ruleValid: true,
            armed: false
        )
        let reason = ProtectionEvaluator.lostReason(tunOff)
        #expect(reason?.type == .tunOff)
    }

    @Test("Triggers ruleMissing only after Watchdog is armed")
    func testRuleInvalidArmedGating() {
        let unarmed = ProtectionSnapshot(
            coreReachable: true,
            consecutiveUnreachable: 0,
            tunEnabled: true,
            ruleValid: false,
            armed: false
        )
        #expect(ProtectionEvaluator.lostReason(unarmed) == nil)

        let armed = ProtectionSnapshot(
            coreReachable: true,
            consecutiveUnreachable: 0,
            tunEnabled: true,
            ruleValid: false,
            armed: true
        )
        let reason = ProtectionEvaluator.lostReason(armed)
        #expect(reason?.type == .ruleMissing)
    }

    @Test("Evaluates recovery conditions accurately for armed and unarmed states")
    func testRecoveryConditions() {
        #expect(
            ProtectionEvaluator.isRecovered(
                coreReachable: true,
                tunEnabled: true,
                ruleValid: false,
                armed: true
            ) == false
        )

        #expect(
            ProtectionEvaluator.isRecovered(
                coreReachable: true,
                tunEnabled: true,
                ruleValid: true,
                armed: true
            ) == true
        )

        #expect(
            ProtectionEvaluator.isRecovered(
                coreReachable: true,
                tunEnabled: true,
                ruleValid: nil,
                armed: false
            ) == true
        )

        #expect(
            ProtectionEvaluator.isRecovered(
                coreReachable: true,
                tunEnabled: false,
                ruleValid: true,
                armed: false
            ) == false
        )
    }

    @Test("Triggers ruleMissing immediately when Clash switches away from Rule mode (Direct/Global)")
    func testNonRuleModeProtection() {
        let directMode = ProtectionSnapshot(
            coreReachable: true,
            consecutiveUnreachable: 0,
            tunEnabled: true,
            ruleModeActive: false,
            ruleValid: true,
            armed: false
        )
        let reason = ProtectionEvaluator.lostReason(directMode)
        #expect(reason?.type == .ruleMissing)

        #expect(
            ProtectionEvaluator.isRecovered(
                coreReachable: true,
                tunEnabled: true,
                ruleModeActive: false,
                ruleValid: true,
                armed: true
            ) == false
        )
    }

    @Test("WatchdogService dynamically updates lostType/lostReason and connectivity signal when VPN state changes")
    func testWatchdogDynamicLostReasonAndMasterDisable() async throws {
        final class MockCoreBox: @unchecked Sendable {
            private let lock = NSLock()
            var reachable = false
            var tunEnabled = false
            var stopped = false

            func snapshot() -> (reachable: Bool, tunEnabled: Bool, stopped: Bool) {
                lock.lock()
                defer { lock.unlock() }
                return (reachable, tunEnabled, stopped)
            }

            func update(reachable: Bool, tunEnabled: Bool) {
                lock.lock()
                self.reachable = reachable
                self.tunEnabled = tunEnabled
                lock.unlock()
            }

            func stop() {
                lock.lock()
                stopped = true
                lock.unlock()
            }
        }

        let sockPath = "/tmp/rg-watchdog-\(UUID().uuidString.prefix(8)).sock"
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
        #expect(Darwin.listen(listenFD, 8) == 0)

        let box = MockCoreBox()
        let serverTask = Task.detached {
            while true {
                let state = box.snapshot()
                if state.stopped { break }
                var clientAddr = sockaddr_un()
                var clientLen = socklen_t(MemoryLayout<sockaddr_un>.size)
                let clientFD = withUnsafeMutablePointer(to: &clientAddr) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                        Darwin.accept(listenFD, sockPtr, &clientLen)
                    }
                }
                if clientFD < 0 { break }
                let cur = box.snapshot()
                if cur.stopped {
                    Darwin.close(clientFD)
                    break
                }
                var buf = [UInt8](repeating: 0, count: 2048)
                _ = Darwin.read(clientFD, &buf, buf.count)
                let resp: String
                if cur.reachable {
                    let body = #"{"mode":"rule","tun":{"enable":\#(cur.tunEnabled ? "true" : "false"),"device":"utun99","inet4-address":[]}}"#
                    resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)"
                } else {
                    let body = #"{"message":"unavailable"}"#
                    resp = "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)"
                }
                let data = Data(resp.utf8)
                data.withUnsafeBytes { raw in
                    if let base = raw.baseAddress {
                        _ = Darwin.write(clientFD, base, data.count)
                    }
                }
                Darwin.close(clientFD)
            }
        }

        let db = try DatabaseManager(path: ":memory:")
        let apiClient = ClashAPIClient(baseURLString: "unix://\(sockPath)", secret: "")
        let watchdog = WatchdogService(
            apiClient: apiClient,
            database: db,
            processMonitor: CoreProcessMonitor(),
            processController: ProcessController()
        )
        let app = ManagedApp(name: "ChatGPT", bundleID: "com.openai.chat", bundlePath: "/Applications/ChatGPT.app", enabled: true)
        var settings = AppSettings()
        settings.masterEnabled = true
        settings.onboardingCompleted = true
        settings.wgOutboundName = "US-Oregon-WG"
        settings.onCoreDown = .blockNetwork

        // 1. Two unreachable checks trigger protectionLost (.coreDown)
        _ = await watchdog.evaluateProtection(apps: [app], settings: settings, egressProbePath: nil, guardianProtecting: true)
        let lostEvent = await watchdog.evaluateProtection(apps: [app], settings: settings, egressProbePath: nil, guardianProtecting: true)
        #expect(lostEvent?.type == .coreDown)
        #expect(await watchdog.isProtectionLost() == true)
        #expect(await watchdog.currentLostType() == .coreDown)
        #expect(await watchdog.consumeVPNConnectivityChange() == true)

        // 2. Core becomes reachable with TUN off -> dynamically updates lostType to .tunOff and signals connectivity change
        box.update(reachable: true, tunEnabled: false)
        _ = await watchdog.evaluateProtection(apps: [app], settings: settings, egressProbePath: nil, guardianProtecting: true)
        #expect(await watchdog.isProtectionLost() == true)
        #expect(await watchdog.currentLostType() == .tunOff)
        #expect(await watchdog.consumeVPNConnectivityChange() == true)
        #expect(await watchdog.liveVPNStatus()?.coreReachable == true)
        #expect(await watchdog.liveVPNStatus()?.tunEnabled == false)

        // 3. Disabling masterEnabled while core/VPN is down clears protectionLost immediately
        settings.masterEnabled = false
        box.update(reachable: false, tunEnabled: false)
        _ = await watchdog.evaluateProtection(apps: [app], settings: settings, egressProbePath: nil, guardianProtecting: false)
        #expect(await watchdog.isProtectionLost() == false)
        #expect(await watchdog.currentLostType() == nil)

        box.stop()
        // Connect once to wake blocking accept() cleanly
        let wakeFD = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        if wakeFD >= 0 {
            _ = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    Darwin.connect(wakeFD, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
                }
            }
            Darwin.close(wakeFD)
        }
        await serverTask.value
    }
}
