import Foundation
import Testing
@testable import RouteGuardCore

@Suite("TrafficCollector & Aggregator Tests")
struct TrafficCollectorTests {
    @Test("Computes byte deltas, detects chains.first == wgOutbound, and deduplicates off-route alerts")
    func testIncrementalDeltaAndOffRouteDetection() {
        var aggregator = TrafficAggregator()
        let appEnabled = ManagedApp(id: "app1", name: "App1", bundleID: "b1", bundlePath: "/Applications/App1.app", enabled: true)
        let appDisabled = ManagedApp(id: "app2", name: "App2", bundleID: "b2", bundlePath: "/Applications/App2.app", enabled: false)

        var settings = AppSettings()
        settings.wgOutboundName = "US-Oregon-WG"
        settings.masterEnabled = true
        settings.allowLAN = false

        let c1 = ClashConnection(
            id: "conn-wg",
            metadata: ClashConnectionMetadata(
                network: "tcp",
                destinationIP: "1.1.1.1",
                host: "one.one.one.one",
                processPath: "/Applications/App1.app/Contents/MacOS/App1"
            ),
            upload: 100,
            download: 500,
            chains: ["US-Oregon-WG", "PROXY"]
        )
        let c2 = ClashConnection(
            id: "conn-leak",
            metadata: ClashConnectionMetadata(
                network: "udp",
                destinationIP: "8.8.8.8",
                host: "dns.google",
                processPath: "/Applications/App1.app/Contents/Helpers/Sub.app/Contents/MacOS/Sub"
            ),
            upload: 50,
            download: 80,
            chains: ["DIRECT", "GLOBAL"]
        )
        let c3 = ClashConnection(
            id: "conn-disabled-app",
            metadata: ClashConnectionMetadata(
                network: "tcp",
                destinationIP: "9.9.9.9",
                host: "quad9.net",
                processPath: "/Applications/App2.app/Contents/MacOS/App2"
            ),
            upload: 300,
            download: 700,
            chains: ["DIRECT"]
        )

        let batch1 = aggregator.process(
            snapshot: ClashConnectionsSnapshot(connections: [c1, c2, c3]),
            apps: [appEnabled, appDisabled],
            settings: settings,
            now: Date(timeIntervalSince1970: 1_796_200_000)
        )

        #expect(batch1.deltas.count == 3)
        // Disabled app is still tracked in stats, but NOT marked as off-route
        #expect(batch1.newAlerts.count == 1)
        #expect(batch1.newAlerts[0].appID == "app1")
        #expect(batch1.newAlerts[0].type == .offRoute)
        #expect(batch1.liveStates["app1"]?.hasOffRoute == true)
        #expect(batch1.liveStates["app1"]?.routedViaGroup == true)
        #expect(batch1.liveStates["app2"]?.hasOffRoute == false)

        // Second tick: c1 grows, c2 stays open (must NOT duplicate alert), c3 disappears
        var c1Next = c1
        c1Next.upload = 250
        c1Next.download = 900

        let batch2 = aggregator.process(
            snapshot: ClashConnectionsSnapshot(connections: [c1Next, c2]),
            apps: [appEnabled, appDisabled],
            settings: settings,
            now: Date(timeIntervalSince1970: 1_796_200_001)
        )

        #expect(batch2.newAlerts.isEmpty)
        let deltaC1 = batch2.deltas.first { $0.appID == "app1" }
        #expect(deltaC1?.upBytes == 150)
        #expect(deltaC1?.downBytes == 400)
        #expect(deltaC1?.newConnCount == 0)
        #expect(deltaC1?.viaWG == true)
    }

    @Test("Allows LAN destination bypass only when allowLAN is true")
    func testAllowLANException() {
        var aggregator = TrafficAggregator()
        let app = ManagedApp(id: "app1", name: "App1", bundleID: "b1", bundlePath: "/Applications/App1.app", enabled: true)
        var settings = AppSettings()
        settings.wgOutboundName = "US-Oregon-WG"
        settings.allowLAN = true

        let lanConn = ClashConnection(
            id: "lan-1",
            metadata: ClashConnectionMetadata(
                network: "tcp",
                destinationIP: "192.168.1.50",
                host: "",
                processPath: "/Applications/App1.app/Contents/MacOS/App1"
            ),
            upload: 10,
            download: 20,
            chains: ["DIRECT"]
        )

        let batch = aggregator.process(
            snapshot: ClashConnectionsSnapshot(connections: [lanConn]),
            apps: [app],
            settings: settings
        )
        #expect(batch.newAlerts.isEmpty)
        #expect(batch.liveStates["app1"]?.hasOffRoute == false)
    }

    @Test("Suppresses transient off-route alerts while preserving liveStates and deltas when recordOffRouteAlerts is false")
    func testSuppressOffRouteAlertsDuringTransition() {
        var aggregator = TrafficAggregator()
        let app = ManagedApp(id: "chrome", name: "Google Chrome", bundleID: "com.google.Chrome", bundlePath: "/Applications/Google Chrome.app", enabled: true)
        var settings = AppSettings()
        settings.wgOutboundName = "US-Oregon-WG"
        settings.blockAllManaged = true

        let leaked = ClashConnection(
            id: "c1",
            metadata: ClashConnectionMetadata(
                network: "tcp",
                destinationIP: "1.1.1.1",
                host: "one.one.one.one",
                processPath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
            ),
            upload: 120,
            download: 340,
            chains: ["US-Oregon-WG", "PROXY"]
        )

        let suppressedBatch = aggregator.process(
            snapshot: ClashConnectionsSnapshot(connections: [leaked]),
            apps: [app],
            settings: settings,
            recordOffRouteAlerts: false
        )
        #expect(suppressedBatch.newAlerts.isEmpty)
        #expect(suppressedBatch.deltas.count == 1)
        #expect(suppressedBatch.liveStates["chrome"]?.hasOffRoute == true)
        #expect(suppressedBatch.liveStates["chrome"]?.activeConnectionCount == 1)

        // Once suppression window ends, an unalerted still-off-route connection is reported normally
        let normalBatch = aggregator.process(
            snapshot: ClashConnectionsSnapshot(connections: [leaked]),
            apps: [app],
            settings: settings,
            recordOffRouteAlerts: true
        )
        #expect(normalBatch.newAlerts.count == 1)
        #expect(normalBatch.newAlerts[0].type == .offRoute)
    }
}
