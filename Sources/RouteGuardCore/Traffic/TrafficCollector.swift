import Foundation

public struct TrafficCollectionBatch: Sendable {
    public var deltas: [TrafficDelta]
    public var liveStates: [String: AppLiveState]
    public var liveConnectionsByApp: [String: [LiveConnectionSummary]]
    public var newAlerts: [AlertRecord]

    public init(
        deltas: [TrafficDelta],
        liveStates: [String: AppLiveState],
        liveConnectionsByApp: [String: [LiveConnectionSummary]],
        newAlerts: [AlertRecord]
    ) {
        self.deltas = deltas
        self.liveStates = liveStates
        self.liveConnectionsByApp = liveConnectionsByApp
        self.newAlerts = newAlerts
    }
}

/// Pure, testable traffic aggregation engine that tracks per-connection byte deltas,
/// evaluates route compliance via `chains.first`, and generates deduplicated off-route alerts.
public struct TrafficAggregator: Sendable {
    private struct TrackedConnection: Sendable {
        var upload: Int64
        var download: Int64
    }

    private var trackedConnections: [String: TrackedConnection] = [:]
    private var alertedOffRouteIDs: Set<String> = []

    public init() {}

    public mutating func process(
        snapshot: ClashConnectionsSnapshot,
        apps: [ManagedApp],
        settings: AppSettings,
        now: Date = Date(),
        calendar: Calendar = .current,
        recordOffRouteAlerts: Bool = true
    ) -> TrafficCollectionBatch {
        let connections = snapshot.connections ?? []
        let hourTS = DateFormatting.hourBucketTimestamp(for: now)
        let day = DateFormatting.dayString(for: now, calendar: calendar)

        var activeIDs = Set<String>()
        activeIDs.reserveCapacity(connections.count)

        var deltas: [TrafficDelta] = []
        var liveStates: [String: AppLiveState] = [:]
        var liveConnectionsByApp: [String: [LiveConnectionSummary]] = [:]
        var newAlerts: [AlertRecord] = []

        for app in apps {
            liveStates[app.id] = AppLiveState.empty(appID: app.id)
            liveConnectionsByApp[app.id] = []
        }

        for conn in connections {
            activeIDs.insert(conn.id)

            guard let processPath = conn.metadata.processPath, !processPath.isEmpty,
                  let matchedApp = AppPathMatcher.match(processPath: processPath, apps: apps) else {
                continue
            }

            let prev = trackedConnections[conn.id]
            let isNewConnection = (prev == nil)

            let deltaUp: Int64
            let deltaDown: Int64
            if let prev {
                deltaUp = conn.upload >= prev.upload ? (conn.upload - prev.upload) : conn.upload
                deltaDown = conn.download >= prev.download ? (conn.download - prev.download) : conn.download
            } else {
                deltaUp = max(0, conn.upload)
                deltaDown = max(0, conn.download)
            }
            trackedConnections[conn.id] = TrackedConnection(upload: conn.upload, download: conn.download)

            let actualOutbound = conn.actualOutbound
            let viaWG = !settings.wgOutboundName.isEmpty && actualOutbound == settings.wgOutboundName
            let isViaGroup = conn.chains.count > 1
            let isBlockedApp = settings.masterEnabled && matchedApp.enabled && settings.blockAllManaged
            let matchedManagedRule = (conn.rulePayload ?? "") == settings.ruleProviderName
                || (!settings.blockRuleProviderName.isEmpty && (conn.rulePayload ?? "") == settings.blockRuleProviderName)
            let isAllowedException = Self.isAllowedBypassDestination(
                destinationIP: conn.metadata.destinationIP,
                allowLAN: settings.allowLAN
            )
            let isOffRoute: Bool
            if isBlockedApp {
                isOffRoute = !actualOutbound.uppercased().hasPrefix("REJECT") && !isAllowedException
            } else {
                isOffRoute = matchedApp.enabled && settings.masterEnabled && !viaWG && !isAllowedException
            }

            let host = conn.metadata.displayHost

            if deltaUp > 0 || deltaDown > 0 || isNewConnection {
                deltas.append(
                    TrafficDelta(
                        appID: matchedApp.id,
                        hourTS: hourTS,
                        day: day,
                        host: host,
                        upBytes: deltaUp,
                        downBytes: deltaDown,
                        newConnCount: isNewConnection ? 1 : 0,
                        viaWG: viaWG,
                        offRouteNewConn: (isNewConnection && isOffRoute) ? 1 : 0
                    )
                )
            }

            var state = liveStates[matchedApp.id] ?? AppLiveState.empty(appID: matchedApp.id)
            state.activeConnectionCount += 1
            if !actualOutbound.isEmpty && !state.currentOutbounds.contains(actualOutbound) {
                state.currentOutbounds.append(actualOutbound)
            }
            if isOffRoute {
                state.hasOffRoute = true
            }
            if matchedApp.enabled && settings.masterEnabled && viaWG && isViaGroup {
                state.routedViaGroup = true
            }
            state.lastSeenAt = now
            liveStates[matchedApp.id] = state

            let summary = LiveConnectionSummary(
                id: conn.id,
                appID: matchedApp.id,
                host: host,
                destinationIP: conn.metadata.destinationIP ?? "",
                destinationPort: conn.metadata.destinationPort ?? "",
                network: (conn.metadata.network ?? "").uppercased(),
                chains: conn.chains,
                actualOutbound: actualOutbound,
                rule: conn.rule ?? "",
                rulePayload: conn.rulePayload ?? "",
                uploadBytes: conn.upload,
                downloadBytes: conn.download,
                isViaWG: viaWG,
                isViaGroup: isViaGroup,
                matchedManagedRule: matchedManagedRule,
                isOffRoute: isOffRoute
            )
            liveConnectionsByApp[matchedApp.id, default: []].append(summary)

            if isOffRoute && recordOffRouteAlerts && alertedOffRouteIDs.insert(conn.id).inserted {
                let outboundLabel = actualOutbound.isEmpty ? "未知出站" : actualOutbound
                let detail = isBlockedApp
                    ? "已设断网的应用「\(matchedApp.name)」连接 \(host) 未被 REJECT，走出了「\(outboundLabel)」(规则: \(conn.rule ?? "-") \(conn.rulePayload ?? ""))"
                    : "应用「\(matchedApp.name)」连接 \(host) 走出了非预期出站「\(outboundLabel)」(规则: \(conn.rule ?? "-") \(conn.rulePayload ?? ""))"
                newAlerts.append(AlertRecord(ts: now, appID: matchedApp.id, type: .offRoute, detail: detail))
            }
        }

        // Prune closed connections so memory stays bounded while keeping their final seen snapshot bytes.
        let closedIDs = trackedConnections.keys.filter { !activeIDs.contains($0) }
        for closedID in closedIDs {
            trackedConnections.removeValue(forKey: closedID)
            alertedOffRouteIDs.remove(closedID)
        }

        return TrafficCollectionBatch(
            deltas: deltas,
            liveStates: liveStates,
            liveConnectionsByApp: liveConnectionsByApp,
            newAlerts: newAlerts
        )
    }

    public static func isAllowedBypassDestination(destinationIP: String?, allowLAN: Bool) -> Bool {
        guard let ip = destinationIP?.trimmingCharacters(in: .whitespacesAndNewlines), !ip.isEmpty else {
            return false
        }
        if isLoopbackIP(ip) {
            return true
        }
        if allowLAN && isPrivateOrLinkLocalIP(ip) {
            return true
        }
        return false
    }

    public static func isLoopbackIP(_ ip: String) -> Bool {
        if ip == "::1" || ip == "0:0:0:0:0:0:0:1" {
            return true
        }
        return ip.hasPrefix("127.")
    }

    public static func isPrivateOrLinkLocalIP(_ ip: String) -> Bool {
        if isLoopbackIP(ip) { return true }
        let lower = ip.lowercased()
        if lower.hasPrefix("10.") || lower.hasPrefix("192.168.") || lower.hasPrefix("169.254.") {
            return true
        }
        if lower.hasPrefix("172.") {
            let rest = lower.dropFirst(4)
            if let second = rest.split(separator: ".", maxSplits: 1).first,
               let octet = Int(second), (16...31).contains(octet) {
                return true
            }
        }
        if lower.contains(":") && (lower.hasPrefix("fc") || lower.hasPrefix("fd") || lower.hasPrefix("fe80:")) {
            return true
        }
        return false
    }
}

public actor TrafficCollector {
    private let apiClient: ClashAPIClient
    private let database: DatabaseManager
    private var aggregator = TrafficAggregator()

    public init(apiClient: ClashAPIClient, database: DatabaseManager) {
        self.apiClient = apiClient
        self.database = database
    }

    public func collectOnce(
        apps: [ManagedApp],
        settings: AppSettings,
        now: Date = Date(),
        recordOffRouteAlerts: Bool = true
    ) async throws -> TrafficCollectionBatch {
        let snapshot = try await apiClient.getConnections()
        let batch = aggregator.process(
            snapshot: snapshot,
            apps: apps,
            settings: settings,
            now: now,
            recordOffRouteAlerts: recordOffRouteAlerts
        )

        if !batch.deltas.isEmpty {
            try await database.recordTrafficDeltas(batch.deltas)
        }
        if recordOffRouteAlerts {
            for alert in batch.newAlerts {
                try await database.insertAlert(alert)
            }
        }
        return batch
    }
}
