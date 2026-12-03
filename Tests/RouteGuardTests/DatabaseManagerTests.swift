import Foundation
import Testing
@testable import RouteGuardCore

@Suite("DatabaseManager Tests")
struct DatabaseManagerTests {
    @Test("App CRUD, settings persistence, and alerts")
    func testCRUDAndSettings() async throws {
        let db = try DatabaseManager(path: ":memory:")
        let app = ManagedApp(
            id: "app-1",
            name: "Safari",
            bundleID: "com.apple.Safari",
            bundlePath: "/Applications/Safari.app",
            extraPaths: ["/usr/local/bin/safari-helper"],
            enabled: true
        )
        try await db.upsertApp(app)

        var apps = try await db.fetchApps()
        #expect(apps.count == 1)
        #expect(apps[0].extraPaths == ["/usr/local/bin/safari-helper"])

        var updated = app
        updated.enabled = true
        updated.blockNetwork = true
        try await db.upsertApp(updated)
        apps = try await db.fetchApps()
        #expect(apps[0].enabled == true)
        #expect(apps[0].blockNetwork == true)
        #expect(apps[0].routeMode == .block)

        var settings = AppSettings()
        #expect(settings.onCoreDown == .blockNetwork)
        settings.wgOutboundName = "US-Oregon-WG"
        settings.allowLAN = true
        settings.blockAllManaged = true
        try await db.saveSettings(settings)
        let loaded = try await db.loadSettings()
        #expect(loaded.wgOutboundName == "US-Oregon-WG")
        #expect(loaded.allowLAN == true)
        #expect(loaded.blockAllManaged == true)
        #expect(loaded.onCoreDown == .blockNetwork)

        try await db.insertAlert(AlertRecord(appID: "app-1", type: .offRoute, detail: "leaked"))
        let alerts = try await db.fetchAlerts(appID: "app-1")
        #expect(alerts.count == 1)
        #expect(alerts[0].type == .offRoute)

        try await db.deleteApp(id: "app-1")
        #expect((try await db.fetchApps()).isEmpty)
    }

    @Test("Traffic aggregation, Top 10 hosts, 90-day hourly compaction, and clearing")
    func testTrafficAndCompaction() async throws {
        let db = try DatabaseManager(path: ":memory:")
        let calendar = Calendar(identifier: .gregorian)
        let now = Date(timeIntervalSince1970: 1_796_200_000) // ~2026-12-02
        let hourNow = DateFormatting.hourBucketTimestamp(for: now)
        let dayNow = DateFormatting.dayString(for: now, calendar: calendar)

        // Old bucket 100 days ago
        let oldDate = calendar.date(byAdding: .day, value: -100, to: now)!
        let oldHour = DateFormatting.hourBucketTimestamp(for: oldDate)
        let oldDay = DateFormatting.dayString(for: oldDate, calendar: calendar)

        try await db.recordTrafficDeltas([
            TrafficDelta(appID: "a1", hourTS: hourNow, day: dayNow, host: "api.example.com", upBytes: 1000, downBytes: 4000, newConnCount: 2, viaWG: true, offRouteNewConn: 0),
            TrafficDelta(appID: "a1", hourTS: hourNow, day: dayNow, host: "cdn.example.com", upBytes: 500, downBytes: 1500, newConnCount: 1, viaWG: false, offRouteNewConn: 1),
            TrafficDelta(appID: "a1", hourTS: oldHour, day: oldDay, host: "old.example.com", upBytes: 200, downBytes: 800, newConnCount: 1, viaWG: true, offRouteNewConn: 0)
        ])

        let summaryToday = try await db.fetchAppTrafficSummaries(range: .today, now: now, calendar: calendar)
        #expect(summaryToday["a1"]?.upBytes == 1500)
        #expect(summaryToday["a1"]?.downBytes == 5500)
        #expect(summaryToday["a1"]?.viaWGTotalBytes == 5000)
        #expect(summaryToday["a1"]?.nonWGTotalBytes == 2000)
        #expect(summaryToday["a1"]?.offRouteConn == 1)

        let topHosts = try await db.fetchTopHosts(appID: "a1", range: .thirtyDays, limit: 10, now: now, calendar: calendar)
        #expect(topHosts.count == 2)
        #expect(topHosts[0].host == "api.example.com")
        #expect(topHosts[0].totalBytes == 5000)

        let compacted = try await db.compactOldHourlyBuckets(retentionDays: 90, now: now, calendar: calendar)
        #expect(compacted == 1)
        #expect(try await db.fetchRawHourlyBucketCount() == 1)

        try await db.clearTrafficStats()
        let afterClear = try await db.fetchAppTrafficSummaries(range: .thirtyDays, now: now, calendar: calendar)
        #expect(afterClear.isEmpty)
    }

    @Test("Today traffic series aligns hour buckets in half-hour timezones (UTC+5:30)")
    func testHalfHourTimezoneTodaySeries() async throws {
        let db = try DatabaseManager(path: ":memory:")
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 19_800)! // UTC+05:30

        let now = Date(timeIntervalSince1970: 1_796_210_100) // arbitrary timestamp
        let hourTS = DateFormatting.hourBucketTimestamp(for: now)
        let day = DateFormatting.dayString(for: now, calendar: calendar)

        try await db.recordTrafficDeltas([
            TrafficDelta(appID: "a1", hourTS: hourTS, day: day, host: "example.com", upBytes: 1234, downBytes: 5678, newConnCount: 1, viaWG: true, offRouteNewConn: 0)
        ])

        let series = try await db.fetchTrafficSeries(appID: "a1", range: .today, now: now, calendar: calendar)
        let totalUp = series.reduce(Int64(0)) { $0 + $1.upBytes }
        let totalDown = series.reduce(Int64(0)) { $0 + $1.downBytes }
        #expect(totalUp == 1234)
        #expect(totalDown == 5678)
    }
}
