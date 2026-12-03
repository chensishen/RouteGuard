import Foundation
import SQLite3

private let sqliteTransient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

public enum DatabaseError: Error, LocalizedError, Sendable {
    case openFailed(String)
    case prepareFailed(String)
    case executeFailed(String)

    public var errorDescription: String? {
        switch self {
        case .openFailed(let msg): return "无法打开数据库: \(msg)"
        case .prepareFailed(let msg): return "SQL 预处理失败: \(msg)"
        case .executeFailed(let msg): return "SQL 执行失败: \(msg)"
        }
    }
}

public struct TrafficDelta: Hashable, Sendable {
    public var appID: String
    public var hourTS: Int64
    public var day: String
    public var host: String
    public var upBytes: Int64
    public var downBytes: Int64
    public var newConnCount: Int64
    public var viaWG: Bool
    public var offRouteNewConn: Int64

    public init(
        appID: String,
        hourTS: Int64,
        day: String,
        host: String,
        upBytes: Int64,
        downBytes: Int64,
        newConnCount: Int64,
        viaWG: Bool,
        offRouteNewConn: Int64
    ) {
        self.appID = appID
        self.hourTS = hourTS
        self.day = day
        self.host = host
        self.upBytes = upBytes
        self.downBytes = downBytes
        self.newConnCount = newConnCount
        self.viaWG = viaWG
        self.offRouteNewConn = offRouteNewConn
    }
}

public actor DatabaseManager {
    private nonisolated(unsafe) var db: OpaquePointer?
    private let encoder = JSONEncoder()
    private let decoder = JSONDecoder()

    public init(path: String = AppSettings.defaultDatabasePath()) throws {
        if path != ":memory:" {
            let url = URL(fileURLWithPath: path)
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        }

        var handle: OpaquePointer?
        let flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX
        let rc = sqlite3_open_v2(path, &handle, flags, nil)
        guard rc == SQLITE_OK, let opened = handle else {
            let msg = handle.flatMap { String(cString: sqlite3_errmsg($0)) } ?? "unknown error"
            if let handle { sqlite3_close(handle) }
            throw DatabaseError.openFailed(msg)
        }
        self.db = opened
        try Self.execute(on: opened, sql: "PRAGMA journal_mode = WAL;")
        try Self.execute(on: opened, sql: "PRAGMA foreign_keys = ON;")
        try Self.execute(on: opened, sql: "PRAGMA busy_timeout = 3000;")
        try Self.createTables(on: opened)
    }

    deinit {
        if let db {
            sqlite3_close(db)
        }
    }

    private static func createTables(on db: OpaquePointer) throws {
        let statements = [
            """
            CREATE TABLE IF NOT EXISTS managed_apps (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                bundle_id TEXT NOT NULL,
                bundle_path TEXT NOT NULL UNIQUE,
                extra_paths TEXT NOT NULL DEFAULT '[]',
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at REAL NOT NULL
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS traffic_buckets (
                app_id TEXT NOT NULL,
                hour_ts INTEGER NOT NULL,
                up_bytes INTEGER NOT NULL DEFAULT 0,
                down_bytes INTEGER NOT NULL DEFAULT 0,
                conn_count INTEGER NOT NULL DEFAULT 0,
                via_wg_up INTEGER NOT NULL DEFAULT 0,
                via_wg_down INTEGER NOT NULL DEFAULT 0,
                off_route_conn INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (app_id, hour_ts)
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS traffic_daily_buckets (
                app_id TEXT NOT NULL,
                day TEXT NOT NULL,
                up_bytes INTEGER NOT NULL DEFAULT 0,
                down_bytes INTEGER NOT NULL DEFAULT 0,
                conn_count INTEGER NOT NULL DEFAULT 0,
                via_wg_up INTEGER NOT NULL DEFAULT 0,
                via_wg_down INTEGER NOT NULL DEFAULT 0,
                off_route_conn INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (app_id, day)
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS host_stats (
                app_id TEXT NOT NULL,
                day TEXT NOT NULL,
                host TEXT NOT NULL,
                up_bytes INTEGER NOT NULL DEFAULT 0,
                down_bytes INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (app_id, day, host)
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                app_id TEXT,
                type TEXT NOT NULL,
                detail TEXT NOT NULL
            );
            """,
            "CREATE INDEX IF NOT EXISTS idx_traffic_buckets_hour ON traffic_buckets(hour_ts);",
            "CREATE INDEX IF NOT EXISTS idx_host_stats_day ON host_stats(day);",
            "CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts DESC);"
        ]
        for sql in statements {
            try Self.execute(on: db, sql: sql)
        }

        // Safe schema migration: ensure block_network column exists on managed_apps
        if !Self.tableHasColumn(on: db, table: "managed_apps", column: "block_network") {
            try Self.execute(on: db, sql: "ALTER TABLE managed_apps ADD COLUMN block_network INTEGER NOT NULL DEFAULT 0;")
        }
    }

    private static func tableHasColumn(on db: OpaquePointer, table: String, column: String) -> Bool {
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, "PRAGMA table_info(\(table));", -1, &stmt, nil) == SQLITE_OK,
              let stmt else {
            return false
        }
        defer { sqlite3_finalize(stmt) }
        while sqlite3_step(stmt) == SQLITE_ROW {
            if let cStr = sqlite3_column_text(stmt, 1), String(cString: cStr) == column {
                return true
            }
        }
        return false
    }

    private static func execute(on db: OpaquePointer, sql: String) throws {
        var errMsg: UnsafeMutablePointer<CChar>?
        let rc = sqlite3_exec(db, sql, nil, nil, &errMsg)
        if rc != SQLITE_OK {
            let msg = errMsg.map { String(cString: $0) } ?? String(cString: sqlite3_errmsg(db))
            if let errMsg { sqlite3_free(errMsg) }
            throw DatabaseError.executeFailed(msg)
        }
    }

    private func execute(_ sql: String) throws {
        guard let db else { throw DatabaseError.executeFailed("database closed") }
        try Self.execute(on: db, sql: sql)
    }

    private func prepare(_ sql: String) throws -> OpaquePointer {
        guard let db else { throw DatabaseError.prepareFailed("database closed") }
        var stmt: OpaquePointer?
        let rc = sqlite3_prepare_v2(db, sql, -1, &stmt, nil)
        guard rc == SQLITE_OK, let prepared = stmt else {
            throw DatabaseError.prepareFailed(String(cString: sqlite3_errmsg(db)))
        }
        return prepared
    }

    private func bindText(_ stmt: OpaquePointer, index: Int32, value: String) {
        sqlite3_bind_text(stmt, index, value, -1, sqliteTransient)
    }

    private func bindOptionalText(_ stmt: OpaquePointer, index: Int32, value: String?) {
        if let value {
            bindText(stmt, index: index, value: value)
        } else {
            sqlite3_bind_null(stmt, index)
        }
    }

    private func columnText(_ stmt: OpaquePointer, index: Int32) -> String {
        guard let cStr = sqlite3_column_text(stmt, index) else { return "" }
        return String(cString: cStr)
    }

    private func columnOptionalText(_ stmt: OpaquePointer, index: Int32) -> String? {
        guard sqlite3_column_type(stmt, index) != SQLITE_NULL,
              let cStr = sqlite3_column_text(stmt, index) else {
            return nil
        }
        return String(cString: cStr)
    }

    private func withTransaction<T>(_ body: () throws -> T) throws -> T {
        try execute("BEGIN IMMEDIATE TRANSACTION;")
        do {
            let result = try body()
            try execute("COMMIT;")
            return result
        } catch {
            try? execute("ROLLBACK;")
            throw error
        }
    }

    // MARK: - Managed Apps

    public func fetchApps() throws -> [ManagedApp] {
        let sql = "SELECT id, name, bundle_id, bundle_path, extra_paths, enabled, block_network, created_at FROM managed_apps ORDER BY created_at ASC, name ASC;"
        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }

        var apps: [ManagedApp] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            let id = columnText(stmt, index: 0)
            let name = columnText(stmt, index: 1)
            let bundleID = columnText(stmt, index: 2)
            let bundlePath = columnText(stmt, index: 3)
            let extraJSON = columnText(stmt, index: 4)
            let enabled = sqlite3_column_int64(stmt, 5) != 0
            let blockNetwork = sqlite3_column_int64(stmt, 6) != 0
            let createdAt = Date(timeIntervalSince1970: sqlite3_column_double(stmt, 7))
            let extraPaths = (try? decoder.decode([String].self, from: Data(extraJSON.utf8))) ?? []
            apps.append(
                ManagedApp(
                    id: id,
                    name: name,
                    bundleID: bundleID,
                    bundlePath: bundlePath,
                    extraPaths: extraPaths,
                    enabled: enabled,
                    blockNetwork: blockNetwork,
                    createdAt: createdAt
                )
            )
        }
        return apps
    }

    public func upsertApp(_ app: ManagedApp) throws {
        let sql = """
        INSERT INTO managed_apps (id, name, bundle_id, bundle_path, extra_paths, enabled, block_network, created_at)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
        ON CONFLICT(id) DO UPDATE SET
            name = excluded.name,
            bundle_id = excluded.bundle_id,
            bundle_path = excluded.bundle_path,
            extra_paths = excluded.extra_paths,
            enabled = excluded.enabled,
            block_network = excluded.block_network;
        """
        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }

        let extraData = try encoder.encode(app.extraPaths)
        let extraString = String(data: extraData, encoding: .utf8) ?? "[]"

        bindText(stmt, index: 1, value: app.id)
        bindText(stmt, index: 2, value: app.name)
        bindText(stmt, index: 3, value: app.bundleID)
        bindText(stmt, index: 4, value: app.bundlePath)
        bindText(stmt, index: 5, value: extraString)
        sqlite3_bind_int64(stmt, 6, app.enabled ? 1 : 0)
        sqlite3_bind_int64(stmt, 7, app.blockNetwork ? 1 : 0)
        sqlite3_bind_double(stmt, 8, app.createdAt.timeIntervalSince1970)

        let rc = sqlite3_step(stmt)
        guard rc == SQLITE_DONE else {
            throw DatabaseError.executeFailed(String(cString: sqlite3_errmsg(db!)))
        }
    }

    public func deleteApp(id: String) throws {
        let stmt = try prepare("DELETE FROM managed_apps WHERE id = ?1;")
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: id)
        let rc = sqlite3_step(stmt)
        guard rc == SQLITE_DONE else {
            throw DatabaseError.executeFailed(String(cString: sqlite3_errmsg(db!)))
        }
    }

    // MARK: - Settings

    public func loadSettings() throws -> AppSettings {
        let stmt = try prepare("SELECT value FROM settings WHERE key = 'app_settings';")
        defer { sqlite3_finalize(stmt) }
        if sqlite3_step(stmt) == SQLITE_ROW {
            let json = columnText(stmt, index: 0)
            if let decoded = try? decoder.decode(AppSettings.self, from: Data(json.utf8)) {
                return decoded
            }
        }
        return AppSettings()
    }

    public func saveSettings(_ settings: AppSettings) throws {
        let data = try encoder.encode(settings)
        let json = String(data: data, encoding: .utf8) ?? "{}"
        let stmt = try prepare(
            "INSERT INTO settings (key, value) VALUES ('app_settings', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value;"
        )
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: json)
        let rc = sqlite3_step(stmt)
        guard rc == SQLITE_DONE else {
            throw DatabaseError.executeFailed(String(cString: sqlite3_errmsg(db!)))
        }
    }

    // MARK: - Traffic Recording & Queries

    public func recordTrafficDeltas(_ deltas: [TrafficDelta]) throws {
        guard !deltas.isEmpty else { return }

        try withTransaction {
            let bucketSQL = """
            INSERT INTO traffic_buckets (app_id, hour_ts, up_bytes, down_bytes, conn_count, via_wg_up, via_wg_down, off_route_conn)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            ON CONFLICT(app_id, hour_ts) DO UPDATE SET
                up_bytes = traffic_buckets.up_bytes + excluded.up_bytes,
                down_bytes = traffic_buckets.down_bytes + excluded.down_bytes,
                conn_count = traffic_buckets.conn_count + excluded.conn_count,
                via_wg_up = traffic_buckets.via_wg_up + excluded.via_wg_up,
                via_wg_down = traffic_buckets.via_wg_down + excluded.via_wg_down,
                off_route_conn = traffic_buckets.off_route_conn + excluded.off_route_conn;
            """
            let hostSQL = """
            INSERT INTO host_stats (app_id, day, host, up_bytes, down_bytes)
            VALUES (?1, ?2, ?3, ?4, ?5)
            ON CONFLICT(app_id, day, host) DO UPDATE SET
                up_bytes = host_stats.up_bytes + excluded.up_bytes,
                down_bytes = host_stats.down_bytes + excluded.down_bytes;
            """

            let bucketStmt = try prepare(bucketSQL)
            defer { sqlite3_finalize(bucketStmt) }
            let hostStmt = try prepare(hostSQL)
            defer { sqlite3_finalize(hostStmt) }

            for delta in deltas {
                let wgUp = delta.viaWG ? delta.upBytes : 0
                let wgDown = delta.viaWG ? delta.downBytes : 0

                sqlite3_reset(bucketStmt)
                sqlite3_clear_bindings(bucketStmt)
                bindText(bucketStmt, index: 1, value: delta.appID)
                sqlite3_bind_int64(bucketStmt, 2, delta.hourTS)
                sqlite3_bind_int64(bucketStmt, 3, delta.upBytes)
                sqlite3_bind_int64(bucketStmt, 4, delta.downBytes)
                sqlite3_bind_int64(bucketStmt, 5, delta.newConnCount)
                sqlite3_bind_int64(bucketStmt, 6, wgUp)
                sqlite3_bind_int64(bucketStmt, 7, wgDown)
                sqlite3_bind_int64(bucketStmt, 8, delta.offRouteNewConn)
                if sqlite3_step(bucketStmt) != SQLITE_DONE {
                    throw DatabaseError.executeFailed(String(cString: sqlite3_errmsg(db!)))
                }

                if !delta.host.isEmpty && (delta.upBytes > 0 || delta.downBytes > 0) {
                    sqlite3_reset(hostStmt)
                    sqlite3_clear_bindings(hostStmt)
                    bindText(hostStmt, index: 1, value: delta.appID)
                    bindText(hostStmt, index: 2, value: delta.day)
                    bindText(hostStmt, index: 3, value: delta.host)
                    sqlite3_bind_int64(hostStmt, 4, delta.upBytes)
                    sqlite3_bind_int64(hostStmt, 5, delta.downBytes)
                    if sqlite3_step(hostStmt) != SQLITE_DONE {
                        throw DatabaseError.executeFailed(String(cString: sqlite3_errmsg(db!)))
                    }
                }
            }
        }
    }

    public func fetchAppTrafficSummaries(
        range: TimeRange,
        now: Date = Date(),
        calendar: Calendar = .current
    ) throws -> [String: AppTrafficSummary] {
        let (startHourTS, startDay) = rangeBounds(range: range, now: now, calendar: calendar)

        var map: [String: AppTrafficSummary] = [:]

        let hourlySQL = """
        SELECT app_id,
               SUM(up_bytes), SUM(down_bytes),
               SUM(via_wg_up), SUM(via_wg_down),
               SUM(conn_count), SUM(off_route_conn)
        FROM traffic_buckets
        WHERE hour_ts >= ?1
        GROUP BY app_id;
        """
        let hourlyStmt = try prepare(hourlySQL)
        defer { sqlite3_finalize(hourlyStmt) }
        sqlite3_bind_int64(hourlyStmt, 1, startHourTS)
        while sqlite3_step(hourlyStmt) == SQLITE_ROW {
            let appID = columnText(hourlyStmt, index: 0)
            map[appID] = AppTrafficSummary(
                appID: appID,
                upBytes: sqlite3_column_int64(hourlyStmt, 1),
                downBytes: sqlite3_column_int64(hourlyStmt, 2),
                viaWGUp: sqlite3_column_int64(hourlyStmt, 3),
                viaWGDown: sqlite3_column_int64(hourlyStmt, 4),
                connCount: sqlite3_column_int64(hourlyStmt, 5),
                offRouteConn: sqlite3_column_int64(hourlyStmt, 6)
            )
        }

        // Also include archived daily buckets in case any day in range was archived.
        let dailySQL = """
        SELECT app_id,
               SUM(up_bytes), SUM(down_bytes),
               SUM(via_wg_up), SUM(via_wg_down),
               SUM(conn_count), SUM(off_route_conn)
        FROM traffic_daily_buckets
        WHERE day >= ?1
        GROUP BY app_id;
        """
        let dailyStmt = try prepare(dailySQL)
        defer { sqlite3_finalize(dailyStmt) }
        bindText(dailyStmt, index: 1, value: startDay)
        while sqlite3_step(dailyStmt) == SQLITE_ROW {
            let appID = columnText(dailyStmt, index: 0)
            var current = map[appID] ?? AppTrafficSummary(
                appID: appID,
                upBytes: 0,
                downBytes: 0,
                viaWGUp: 0,
                viaWGDown: 0,
                connCount: 0,
                offRouteConn: 0
            )
            current.upBytes += sqlite3_column_int64(dailyStmt, 1)
            current.downBytes += sqlite3_column_int64(dailyStmt, 2)
            current.viaWGUp += sqlite3_column_int64(dailyStmt, 3)
            current.viaWGDown += sqlite3_column_int64(dailyStmt, 4)
            current.connCount += sqlite3_column_int64(dailyStmt, 5)
            current.offRouteConn += sqlite3_column_int64(dailyStmt, 6)
            map[appID] = current
        }

        return map
    }

    public func fetchTrafficSeries(
        appID: String? = nil,
        range: TimeRange,
        now: Date = Date(),
        calendar: Calendar = .current
    ) throws -> [TrafficPoint] {
        let (startHourTS, startDay) = rangeBounds(range: range, now: now, calendar: calendar)

        if range == .today {
            let sql: String
            if appID != nil {
                sql = """
                SELECT hour_ts,
                       SUM(up_bytes), SUM(down_bytes),
                       SUM(via_wg_up), SUM(via_wg_down),
                       SUM(conn_count), SUM(off_route_conn)
                FROM traffic_buckets
                WHERE hour_ts >= ?1 AND app_id = ?2
                GROUP BY hour_ts
                ORDER BY hour_ts ASC;
                """
            } else {
                sql = """
                SELECT hour_ts,
                       SUM(up_bytes), SUM(down_bytes),
                       SUM(via_wg_up), SUM(via_wg_down),
                       SUM(conn_count), SUM(off_route_conn)
                FROM traffic_buckets
                WHERE hour_ts >= ?1
                GROUP BY hour_ts
                ORDER BY hour_ts ASC;
                """
            }
            let stmt = try prepare(sql)
            defer { sqlite3_finalize(stmt) }
            sqlite3_bind_int64(stmt, 1, startHourTS)
            if let appID {
                bindText(stmt, index: 2, value: appID)
            }

            var byHour: [Int64: (Int64, Int64, Int64, Int64, Int64, Int64)] = [:]
            while sqlite3_step(stmt) == SQLITE_ROW {
                let h = sqlite3_column_int64(stmt, 0)
                byHour[h] = (
                    sqlite3_column_int64(stmt, 1),
                    sqlite3_column_int64(stmt, 2),
                    sqlite3_column_int64(stmt, 3),
                    sqlite3_column_int64(stmt, 4),
                    sqlite3_column_int64(stmt, 5),
                    sqlite3_column_int64(stmt, 6)
                )
            }

            let startOfDay = calendar.startOfDay(for: now)
            let currentHour = DateFormatting.hourBucketTimestamp(for: now)
            var points: [TrafficPoint] = []
            var cursor = DateFormatting.hourBucketTimestamp(for: startOfDay)
            let endCursor = max(cursor, currentHour)
            let formatter = DateFormatter()
            formatter.timeZone = calendar.timeZone
            formatter.dateFormat = "HH:00"
            while cursor <= endCursor {
                let vals = byHour[cursor] ?? (0, 0, 0, 0, 0, 0)
                let date = Date(timeIntervalSince1970: TimeInterval(cursor))
                points.append(
                    TrafficPoint(
                        timestamp: date,
                        label: formatter.string(from: date),
                        upBytes: vals.0,
                        downBytes: vals.1,
                        viaWGUp: vals.2,
                        viaWGDown: vals.3,
                        connCount: vals.4,
                        offRouteConn: vals.5
                    )
                )
                cursor += 3600
            }
            return points
        } else {
            // Aggregate hourly buckets by local day + any archived daily buckets
            let hourlySQL: String
            if appID != nil {
                hourlySQL = """
                SELECT hour_ts, up_bytes, down_bytes, via_wg_up, via_wg_down, conn_count, off_route_conn
                FROM traffic_buckets
                WHERE hour_ts >= ?1 AND app_id = ?2;
                """
            } else {
                hourlySQL = """
                SELECT hour_ts, up_bytes, down_bytes, via_wg_up, via_wg_down, conn_count, off_route_conn
                FROM traffic_buckets
                WHERE hour_ts >= ?1;
                """
            }
            let stmt = try prepare(hourlySQL)
            defer { sqlite3_finalize(stmt) }
            sqlite3_bind_int64(stmt, 1, startHourTS)
            if let appID {
                bindText(stmt, index: 2, value: appID)
            }

            var byDay: [String: (Int64, Int64, Int64, Int64, Int64, Int64)] = [:]
            while sqlite3_step(stmt) == SQLITE_ROW {
                let ts = Date(timeIntervalSince1970: TimeInterval(sqlite3_column_int64(stmt, 0)))
                let day = DateFormatting.dayString(for: ts, calendar: calendar)
                var cur = byDay[day] ?? (0, 0, 0, 0, 0, 0)
                cur.0 += sqlite3_column_int64(stmt, 1)
                cur.1 += sqlite3_column_int64(stmt, 2)
                cur.2 += sqlite3_column_int64(stmt, 3)
                cur.3 += sqlite3_column_int64(stmt, 4)
                cur.4 += sqlite3_column_int64(stmt, 5)
                cur.5 += sqlite3_column_int64(stmt, 6)
                byDay[day] = cur
            }

            let dailySQL: String
            if appID != nil {
                dailySQL = """
                SELECT day, SUM(up_bytes), SUM(down_bytes), SUM(via_wg_up), SUM(via_wg_down), SUM(conn_count), SUM(off_route_conn)
                FROM traffic_daily_buckets
                WHERE day >= ?1 AND app_id = ?2
                GROUP BY day;
                """
            } else {
                dailySQL = """
                SELECT day, SUM(up_bytes), SUM(down_bytes), SUM(via_wg_up), SUM(via_wg_down), SUM(conn_count), SUM(off_route_conn)
                FROM traffic_daily_buckets
                WHERE day >= ?1
                GROUP BY day;
                """
            }
            let dStmt = try prepare(dailySQL)
            defer { sqlite3_finalize(dStmt) }
            bindText(dStmt, index: 1, value: startDay)
            if let appID {
                bindText(dStmt, index: 2, value: appID)
            }
            while sqlite3_step(dStmt) == SQLITE_ROW {
                let day = columnText(dStmt, index: 0)
                var cur = byDay[day] ?? (0, 0, 0, 0, 0, 0)
                cur.0 += sqlite3_column_int64(dStmt, 1)
                cur.1 += sqlite3_column_int64(dStmt, 2)
                cur.2 += sqlite3_column_int64(dStmt, 3)
                cur.3 += sqlite3_column_int64(dStmt, 4)
                cur.4 += sqlite3_column_int64(dStmt, 5)
                cur.5 += sqlite3_column_int64(dStmt, 6)
                byDay[day] = cur
            }

            var points: [TrafficPoint] = []
            let todayStart = calendar.startOfDay(for: now)
            let days = range.daysCount
            let labelFmt = DateFormatter()
            labelFmt.timeZone = calendar.timeZone
            labelFmt.dateFormat = "MM-dd"
            for offset in stride(from: days - 1, through: 0, by: -1) {
                if let date = calendar.date(byAdding: .day, value: -offset, to: todayStart) {
                    let key = DateFormatting.dayString(for: date, calendar: calendar)
                    let vals = byDay[key] ?? (0, 0, 0, 0, 0, 0)
                    points.append(
                        TrafficPoint(
                            timestamp: date,
                            label: labelFmt.string(from: date),
                            upBytes: vals.0,
                            downBytes: vals.1,
                            viaWGUp: vals.2,
                            viaWGDown: vals.3,
                            connCount: vals.4,
                            offRouteConn: vals.5
                        )
                    )
                }
            }
            return points
        }
    }

    public func fetchTopHosts(
        appID: String? = nil,
        range: TimeRange,
        limit: Int = 10,
        now: Date = Date(),
        calendar: Calendar = .current
    ) throws -> [AggregatedHostStat] {
        let (_, startDay) = rangeBounds(range: range, now: now, calendar: calendar)
        let sql: String
        if appID != nil {
            sql = """
            SELECT host, SUM(up_bytes) AS up_b, SUM(down_bytes) AS down_b
            FROM host_stats
            WHERE day >= ?1 AND app_id = ?2
            GROUP BY host
            ORDER BY (up_b + down_b) DESC
            LIMIT ?3;
            """
        } else {
            sql = """
            SELECT host, SUM(up_bytes) AS up_b, SUM(down_bytes) AS down_b
            FROM host_stats
            WHERE day >= ?1
            GROUP BY host
            ORDER BY (up_b + down_b) DESC
            LIMIT ?2;
            """
        }
        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: startDay)
        if let appID {
            bindText(stmt, index: 2, value: appID)
            sqlite3_bind_int64(stmt, 3, Int64(limit))
        } else {
            sqlite3_bind_int64(stmt, 2, Int64(limit))
        }

        var results: [AggregatedHostStat] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            results.append(
                AggregatedHostStat(
                    host: columnText(stmt, index: 0),
                    upBytes: sqlite3_column_int64(stmt, 1),
                    downBytes: sqlite3_column_int64(stmt, 2)
                )
            )
        }
        return results
    }

    /// Compacts hourly buckets older than `retentionDays` (default 90) into `traffic_daily_buckets` and deletes those hourly rows.
    public func compactOldHourlyBuckets(
        retentionDays: Int = 90,
        now: Date = Date(),
        calendar: Calendar = .current
    ) throws -> Int {
        guard let cutoffDate = calendar.date(byAdding: .day, value: -retentionDays, to: calendar.startOfDay(for: now)) else {
            return 0
        }
        let cutoffTS = Int64(cutoffDate.timeIntervalSince1970)

        var compactedCount = 0
        try withTransaction {
            let selectSQL = """
            SELECT app_id, hour_ts, up_bytes, down_bytes, conn_count, via_wg_up, via_wg_down, off_route_conn
            FROM traffic_buckets
            WHERE hour_ts < ?1;
            """
            let selectStmt = try prepare(selectSQL)
            defer { sqlite3_finalize(selectStmt) }
            sqlite3_bind_int64(selectStmt, 1, cutoffTS)

            let upsertSQL = """
            INSERT INTO traffic_daily_buckets (app_id, day, up_bytes, down_bytes, conn_count, via_wg_up, via_wg_down, off_route_conn)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            ON CONFLICT(app_id, day) DO UPDATE SET
                up_bytes = traffic_daily_buckets.up_bytes + excluded.up_bytes,
                down_bytes = traffic_daily_buckets.down_bytes + excluded.down_bytes,
                conn_count = traffic_daily_buckets.conn_count + excluded.conn_count,
                via_wg_up = traffic_daily_buckets.via_wg_up + excluded.via_wg_up,
                via_wg_down = traffic_daily_buckets.via_wg_down + excluded.via_wg_down,
                off_route_conn = traffic_daily_buckets.off_route_conn + excluded.off_route_conn;
            """
            let upsertStmt = try prepare(upsertSQL)
            defer { sqlite3_finalize(upsertStmt) }

            while sqlite3_step(selectStmt) == SQLITE_ROW {
                let appID = columnText(selectStmt, index: 0)
                let hourTS = sqlite3_column_int64(selectStmt, 1)
                let day = DateFormatting.dayString(for: Date(timeIntervalSince1970: TimeInterval(hourTS)), calendar: calendar)

                sqlite3_reset(upsertStmt)
                sqlite3_clear_bindings(upsertStmt)
                bindText(upsertStmt, index: 1, value: appID)
                bindText(upsertStmt, index: 2, value: day)
                sqlite3_bind_int64(upsertStmt, 3, sqlite3_column_int64(selectStmt, 2))
                sqlite3_bind_int64(upsertStmt, 4, sqlite3_column_int64(selectStmt, 3))
                sqlite3_bind_int64(upsertStmt, 5, sqlite3_column_int64(selectStmt, 4))
                sqlite3_bind_int64(upsertStmt, 6, sqlite3_column_int64(selectStmt, 5))
                sqlite3_bind_int64(upsertStmt, 7, sqlite3_column_int64(selectStmt, 6))
                sqlite3_bind_int64(upsertStmt, 8, sqlite3_column_int64(selectStmt, 7))
                if sqlite3_step(upsertStmt) != SQLITE_DONE {
                    throw DatabaseError.executeFailed(String(cString: sqlite3_errmsg(db!)))
                }
                compactedCount += 1
            }

            if compactedCount > 0 {
                let deleteStmt = try prepare("DELETE FROM traffic_buckets WHERE hour_ts < ?1;")
                defer { sqlite3_finalize(deleteStmt) }
                sqlite3_bind_int64(deleteStmt, 1, cutoffTS)
                if sqlite3_step(deleteStmt) != SQLITE_DONE {
                    throw DatabaseError.executeFailed(String(cString: sqlite3_errmsg(db!)))
                }
            }
        }
        return compactedCount
    }

    public func fetchRawHourlyBucketCount() throws -> Int {
        let stmt = try prepare("SELECT COUNT(*) FROM traffic_buckets;")
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_step(stmt) == SQLITE_ROW else { return 0 }
        return Int(sqlite3_column_int64(stmt, 0))
    }

    // MARK: - Alerts

    public func insertAlert(_ alert: AlertRecord) throws {
        let stmt = try prepare("INSERT INTO alerts (ts, app_id, type, detail) VALUES (?1, ?2, ?3, ?4);")
        defer { sqlite3_finalize(stmt) }
        sqlite3_bind_double(stmt, 1, alert.ts.timeIntervalSince1970)
        bindOptionalText(stmt, index: 2, value: alert.appID)
        bindText(stmt, index: 3, value: alert.type.rawValue)
        bindText(stmt, index: 4, value: alert.detail)
        let rc = sqlite3_step(stmt)
        guard rc == SQLITE_DONE else {
            throw DatabaseError.executeFailed(String(cString: sqlite3_errmsg(db!)))
        }
    }

    public func fetchAlerts(appID: String? = nil, limit: Int = 200) throws -> [AlertRecord] {
        let sql: String
        if appID != nil {
            sql = "SELECT id, ts, app_id, type, detail FROM alerts WHERE app_id = ?1 ORDER BY ts DESC, id DESC LIMIT ?2;"
        } else {
            sql = "SELECT id, ts, app_id, type, detail FROM alerts ORDER BY ts DESC, id DESC LIMIT ?1;"
        }
        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }
        if let appID {
            bindText(stmt, index: 1, value: appID)
            sqlite3_bind_int64(stmt, 2, Int64(limit))
        } else {
            sqlite3_bind_int64(stmt, 1, Int64(limit))
        }

        var items: [AlertRecord] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            let id = sqlite3_column_int64(stmt, 0)
            let ts = Date(timeIntervalSince1970: sqlite3_column_double(stmt, 1))
            let aID = columnOptionalText(stmt, index: 2)
            let rawType = columnText(stmt, index: 3)
            let detail = columnText(stmt, index: 4)
            let type = AlertType(rawValue: rawType) ?? .offRoute
            items.append(AlertRecord(id: id, ts: ts, appID: aID, type: type, detail: detail))
        }
        return items
    }

    public func clearTrafficStats() throws {
        try withTransaction {
            try execute("DELETE FROM traffic_buckets;")
            try execute("DELETE FROM traffic_daily_buckets;")
            try execute("DELETE FROM host_stats;")
        }
    }

    public func clearAlerts() throws {
        try execute("DELETE FROM alerts;")
    }

    private func rangeBounds(range: TimeRange, now: Date, calendar: Calendar) -> (startHourTS: Int64, startDay: String) {
        let todayStart = calendar.startOfDay(for: now)
        let offsetDays = -(range.daysCount - 1)
        let startDate = calendar.date(byAdding: .day, value: offsetDays, to: todayStart) ?? todayStart
        let startHourTS = DateFormatting.hourBucketTimestamp(for: startDate)
        let startDay = DateFormatting.dayString(for: startDate, calendar: calendar)
        return (startHourTS, startDay)
    }
}
