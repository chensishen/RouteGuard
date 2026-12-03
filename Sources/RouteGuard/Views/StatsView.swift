import Charts
import RouteGuardCore
import SwiftUI

struct StatsView: View {
    @Bindable var coordinator: AppCoordinator
    @State private var confirmClear = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                headerBar
                kpiCards
                trendCard
                perAppBreakdownCard
                topHostsCard
            }
            .padding(20)
        }
        .task {
            await coordinator.refreshStatisticsData()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        .alert("确定清空所有统计数据？", isPresented: $confirmClear) {
            Button("取消", role: .cancel) {}
            Button("清空", role: .destructive) {
                Task { await coordinator.clearAllTrafficStats() }
            }
        } message: {
            Text("将删除全部小时流量桶、历史天桶与主机统计记录，受管应用列表与设置会保留。")
        }
    }

    private var headerBar: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text("流量统计")
                    .font(.title2.weight(.semibold))
                Text("按应用累计上行、下行、经 WireGuard 与未经 WireGuard 流量（小时桶保留 90 天）")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Picker("时间范围", selection: $coordinator.statsTimeRange) {
                ForEach(TimeRange.allCases) { r in
                    Text(r.displayName).tag(r)
                }
            }
            .pickerStyle(.segmented)
            .frame(width: 240)
            .onChange(of: coordinator.statsTimeRange) { _, _ in
                Task { await coordinator.refreshStatisticsData() }
            }

            Button("刷新") {
                Task { await coordinator.refreshStatisticsData() }
            }

            Button("清空统计", role: .destructive) {
                confirmClear = true
            }
        }
    }

    private var kpiCards: some View {
        let totals = coordinator.selectedRangeSummaries.values.reduce(
            (up: Int64(0), down: Int64(0), viaWG: Int64(0), nonWG: Int64(0), conns: Int64(0), offRoute: Int64(0))
        ) { acc, item in
            (
                acc.up + item.upBytes,
                acc.down + item.downBytes,
                acc.viaWG + item.viaWGTotalBytes,
                acc.nonWG + item.nonWGTotalBytes,
                acc.conns + item.connCount,
                acc.offRoute + item.offRouteConn
            )
        }

        return HStack(spacing: 12) {
            kpiBox(title: "总上行", value: DateFormatting.formatBytes(totals.up), color: .green)
            kpiBox(title: "总下行", value: DateFormatting.formatBytes(totals.down), color: .blue)
            kpiBox(title: "经 WireGuard", value: DateFormatting.formatBytes(totals.viaWG), color: .teal)
            kpiBox(title: "未经 WireGuard", value: DateFormatting.formatBytes(totals.nonWG), color: .orange)
            kpiBox(title: "连接数 / 偏离", value: "\(totals.conns) / \(totals.offRoute)", color: totals.offRoute > 0 ? .red : .secondary)
        }
    }

    private func kpiBox(title: String, value: String, color: Color) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title)
                .font(.caption)
                .foregroundStyle(.secondary)
            Text(value)
                .font(.title3.weight(.semibold))
                .foregroundStyle(color)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(14)
        .background(.background.secondary)
        .clipShape(RoundedRectangle(cornerRadius: 10))
    }

    private var trendCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("全部受管应用流量趋势（\(coordinator.statsTimeRange.displayName)）")
                .font(.headline)

            if coordinator.selectedRangeSeries.allSatisfy({ $0.upBytes + $0.downBytes == 0 }) {
                Text("当前时间范围内暂无流量记录")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(height: 180)
                    .frame(maxWidth: .infinity)
            } else {
                Chart(coordinator.selectedRangeSeries) { point in
                    BarMark(
                        x: .value("时间", point.label),
                        y: .value("经 WireGuard", Double(point.viaWGUp + point.viaWGDown) / (1024.0 * 1024.0))
                    )
                    .foregroundStyle(.teal)

                    BarMark(
                        x: .value("时间", point.label),
                        y: .value("非 WireGuard", Double(max(0, (point.upBytes + point.downBytes) - (point.viaWGUp + point.viaWGDown))) / (1024.0 * 1024.0))
                    )
                    .foregroundStyle(.orange)
                }
                .chartYAxisLabel("MB")
                .frame(height: 210)
            }
        }
        .padding(16)
        .background(.background.secondary)
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    private var perAppBreakdownCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("分应用汇总")
                .font(.headline)

            if coordinator.apps.isEmpty {
                Text("暂无受管应用")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(coordinator.apps) { app in
                    let stat = coordinator.selectedRangeSummaries[app.id]
                    HStack(spacing: 10) {
                        Image(nsImage: coordinator.appIcon(for: app))
                            .resizable()
                            .frame(width: 24, height: 24)
                        Text(app.name)
                            .font(.subheadline.weight(.medium))
                            .frame(width: 150, alignment: .leading)
                        Spacer()
                        Text("↑ \(DateFormatting.formatBytes(stat?.upBytes ?? 0))")
                            .font(.caption)
                            .frame(width: 90, alignment: .trailing)
                        Text("↓ \(DateFormatting.formatBytes(stat?.downBytes ?? 0))")
                            .font(.caption)
                            .frame(width: 90, alignment: .trailing)
                        Text("WG \(DateFormatting.formatBytes(stat?.viaWGTotalBytes ?? 0))")
                            .font(.caption)
                            .foregroundStyle(.teal)
                            .frame(width: 100, alignment: .trailing)
                        Text("连接 \(stat?.connCount ?? 0)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .frame(width: 75, alignment: .trailing)
                        Text("偏离 \(stat?.offRouteConn ?? 0)")
                            .font(.caption)
                            .foregroundStyle((stat?.offRouteConn ?? 0) > 0 ? .red : .secondary)
                            .frame(width: 65, alignment: .trailing)
                    }
                    Divider()
                }
            }
        }
        .padding(16)
        .background(.background.secondary)
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    private var topHostsCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("目标主机 Top 10（全部受管应用）")
                .font(.headline)

            if coordinator.selectedRangeTopHosts.isEmpty {
                Text("暂无主机统计")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(coordinator.selectedRangeTopHosts) { host in
                    HStack {
                        Text(host.host)
                            .font(.system(.caption, design: .monospaced))
                        Spacer()
                        Text("总计 \(DateFormatting.formatBytes(host.totalBytes)) (↑ \(DateFormatting.formatBytes(host.upBytes)) / ↓ \(DateFormatting.formatBytes(host.downBytes)))")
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
}
