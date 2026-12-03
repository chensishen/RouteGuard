import AppKit
import Charts
import RouteGuardCore
import SwiftUI

struct AppDetailView: View {
    @Bindable var coordinator: AppCoordinator
    let app: ManagedApp

    @State private var range: TimeRange = .today
    @State private var series: [TrafficPoint] = []
    @State private var topHosts: [AggregatedHostStat] = []
    @State private var appAlerts: [AlertRecord] = []
    @State private var newExtraPath: String = ""

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                headerCard
                extraPathsCard
                trendChartCard
                topHostsCard
                liveConnectionsCard
                alertsCard
            }
            .padding(20)
        }
        .task(id: "\(app.id)-\(range.rawValue)") {
            await reloadDetail()
        }
    }

    private var headerCard: some View {
        let state = coordinator.appEnforcementState(for: app)
        let today = coordinator.todaySummaries[app.id]
        let appSuspects = coordinator.bypassSuspects.filter { $0.appID == app.id }

        return VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 14) {
                Image(nsImage: coordinator.appIcon(for: app))
                    .resizable()
                    .frame(width: 48, height: 48)

                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 8) {
                        Text(app.name)
                            .font(.title2.weight(.semibold))
                        Text(state.displayName)
                            .font(.caption.weight(.semibold))
                            .padding(.horizontal, 8)
                            .padding(.vertical, 2)
                            .background(stateColor(state).opacity(0.15))
                            .foregroundStyle(stateColor(state))
                            .clipShape(Capsule())
                    }
                    Text("\(app.bundleID) · \(app.bundlePath)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                    Text("今日上行 \(DateFormatting.formatBytes(today?.upBytes ?? 0)) · 下行 \(DateFormatting.formatBytes(today?.downBytes ?? 0)) · 连接 \(today?.connCount ?? 0)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                Spacer()

                VStack(alignment: .trailing, spacing: 8) {
                    Toggle("纳入线路管控", isOn: Binding(
                        get: { app.enabled },
                        set: { val in Task { await coordinator.toggleAppEnabled(app, enabled: val) } }
                    ))
                    .toggleStyle(.switch)

                    HStack {
                        Button("断开连接") {
                            Task { await coordinator.closeActiveConnections(for: app) }
                        }
                        .controlSize(.small)

                        Button("移除", role: .destructive) {
                            Task { await coordinator.removeApp(app) }
                        }
                        .controlSize(.small)
                    }
                }
            }

            if !appSuspects.isEmpty {
                HStack(spacing: 10) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.red)
                    Text("检测到 \(appSuspects.count) 条未经 TUN 的直连连接，重启应用才能清除")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.red)
                    Spacer()
                    Button("重启应用") {
                        Task { await coordinator.restartApp(app) }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.red)
                    .controlSize(.small)
                    .disabled(coordinator.isProtectionLost && !coordinator.isGuardianProtectingOfflineApps)
                }
                .padding(10)
                .background(Color.red.opacity(0.08))
                .clipShape(RoundedRectangle(cornerRadius: 8))
            }
        }
        .padding(16)
        .background(.background.secondary)
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    private var extraPathsCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("额外进程路径（包外调用的程序 / CLI）")
                    .font(.headline)
                Spacer()
                Button("选择文件") {
                    let panel = NSOpenPanel()
                    panel.canChooseDirectories = true
                    panel.canChooseFiles = true
                    panel.allowsMultipleSelection = false
                    if panel.runModal() == .OK, let url = panel.url {
                        Task {
                            var next = app.extraPaths
                            next.append(url.path)
                            await coordinator.updateExtraPaths(for: app, extraPaths: next)
                        }
                    }
                }
                .controlSize(.small)
            }

            HStack {
                TextField("/usr/local/bin/helper 或外部 .app 路径", text: $newExtraPath)
                    .textFieldStyle(.roundedBorder)
                Button("添加") {
                    let trimmed = newExtraPath.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !trimmed.isEmpty else { return }
                    newExtraPath = ""
                    Task {
                        var next = app.extraPaths
                        next.append(trimmed)
                        await coordinator.updateExtraPaths(for: app, extraPaths: next)
                    }
                }
                .disabled(newExtraPath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }

            if app.extraPaths.isEmpty {
                Text("未配置额外路径。默认已通过前缀正则覆盖整个 .app 包及其所有 Helper 子进程。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(app.extraPaths, id: \.self) { path in
                    HStack {
                        Text(path)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                        Spacer()
                        Button {
                            Task {
                                let next = app.extraPaths.filter { $0 != path }
                                await coordinator.updateExtraPaths(for: app, extraPaths: next)
                            }
                        } label: {
                            Image(systemName: "trash")
                                .foregroundStyle(.red)
                        }
                        .buttonStyle(.borderless)
                    }
                }
            }
        }
        .padding(16)
        .background(.background.secondary)
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    private var trendChartCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("流量趋势")
                    .font(.headline)
                Spacer()
                Picker("时间范围", selection: $range) {
                    ForEach(TimeRange.allCases) { r in
                        Text(r.displayName).tag(r)
                    }
                }
                .pickerStyle(.segmented)
                .frame(width: 220)
            }

            if series.allSatisfy({ $0.upBytes + $0.downBytes == 0 }) {
                Text("该时段暂无流量数据")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(height: 160)
                    .frame(maxWidth: .infinity)
            } else {
                Chart(series) { point in
                    BarMark(
                        x: .value("时间", point.label),
                        y: .value("下行", Double(point.downBytes) / 1024.0)
                    )
                    .foregroundStyle(.blue.opacity(0.8))

                    BarMark(
                        x: .value("时间", point.label),
                        y: .value("上行", Double(point.upBytes) / 1024.0)
                    )
                    .foregroundStyle(.green.opacity(0.8))
                }
                .chartYAxisLabel("KB")
                .frame(height: 180)
            }
        }
        .padding(16)
        .background(.background.secondary)
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    private var topHostsCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("目标主机 Top 10（\(range.displayName)）")
                .font(.headline)

            if topHosts.isEmpty {
                Text("暂无目标主机统计")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(topHosts) { item in
                    HStack {
                        Text(item.host)
                            .font(.system(.caption, design: .monospaced))
                            .lineLimit(1)
                        Spacer()
                        Text("↑ \(DateFormatting.formatBytes(item.upBytes))  ↓ \(DateFormatting.formatBytes(item.downBytes))")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Divider()
                }
            }
        }
        .padding(16)
        .background(.background.secondary)
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    private var liveConnectionsCard: some View {
        let conns = coordinator.liveConnectionsByApp[app.id] ?? []

        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("当前活跃连接 (\(conns.count))")
                    .font(.headline)
                Spacer()
                Button("全部断开") {
                    Task { await coordinator.closeActiveConnections(for: app) }
                }
                .controlSize(.small)
                .disabled(conns.isEmpty)
            }

            if conns.isEmpty {
                Text("当前无活跃连接")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(conns.prefix(20)) { conn in
                    HStack {
                        Text(conn.network)
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 5)
                            .padding(.vertical, 2)
                            .background(Color.secondary.opacity(0.15))
                            .clipShape(RoundedRectangle(cornerRadius: 4))
                        Text(conn.host)
                            .font(.system(.caption, design: .monospaced))
                            .lineLimit(1)
                        Spacer()
                        if !conn.rule.isEmpty {
                            Text("\(conn.rule)\(conn.rulePayload.isEmpty ? "" : ":\(conn.rulePayload)")")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        Text(conn.chains.joined(separator: " → "))
                            .font(.caption.weight(.medium))
                            .foregroundStyle(conn.isOffRoute ? .red : (conn.isViaWG ? (conn.isViaGroup ? .orange : .green) : .secondary))
                    }
                }
            }
        }
        .padding(16)
        .background(.background.secondary)
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    private var alertsCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("偏离与异常记录")
                .font(.headline)

            if appAlerts.isEmpty {
                Text("暂无偏离记录")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(appAlerts.prefix(15)) { alert in
                    HStack(alignment: .top) {
                        Text(alert.ts.formatted(date: .abbreviated, time: .standard))
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .frame(width: 130, alignment: .leading)
                        Text(alert.detail)
                            .font(.caption)
                    }
                    Divider()
                }
            }
        }
        .padding(16)
        .background(.background.secondary)
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    private func reloadDetail() async {
        let data = await coordinator.fetchDetailData(for: app.id, range: range)
        self.series = data.series
        self.topHosts = data.hosts
        self.appAlerts = data.alerts
    }

    private func stateColor(_ state: AppEnforcementState) -> Color {
        switch state {
        case .enforced: return .green
        case .blocked: return .purple
        case .disabled: return .secondary
        case .impaired: return .red
        case .frozen: return .orange
        }
    }
}
