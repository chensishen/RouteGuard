import RouteGuardCore
import SwiftUI

struct DiagnosticsView: View {
    @Bindable var coordinator: AppCoordinator

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                guardianCard
                healthCard
                HStack(alignment: .top, spacing: 16) {
                    egressProbeCard
                    bypassInspectorCard
                }
                alertsLogCard
            }
            .padding(20)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
    }

    private var guardianCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("内置无 VPN 断网保护")
                    .font(.title3.weight(.semibold))
                Spacer()
                Button("刷新状态") {
                    Task { await coordinator.syncGuardianConfig() }
                }
                Button {
                    Task {
                        if coordinator.guardianStatus != nil {
                            await coordinator.restartBuiltInGuardian()
                        } else {
                            await coordinator.enableBuiltInGuardian()
                        }
                    }
                } label: {
                    if coordinator.isInstallingGuardian {
                        ProgressView().controlSize(.small)
                    } else if coordinator.isGuardianUpdateNeeded {
                        Text("更新内置保护")
                    } else {
                        Text(coordinator.guardianStatus != nil ? "重启内置保护" : "启用内置断网保护")
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(coordinator.isInstallingGuardian)
            }

            if let status = coordinator.guardianStatus {
                HStack(spacing: 10) {
                    Image(systemName: status.mode == .blocking ? "lock.shield.fill" : "checkmark.shield.fill")
                        .foregroundStyle(status.mode == .blocking ? .purple : .green)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("\(status.mode.displayName) · 内置引擎 PID \(status.daemonPID) · TUN \(status.guardianTUNInterface ?? "待机关闭") · 仅管控 \(status.managedAppCount) 个应用")
                            .font(.subheadline.weight(.medium))
                        Text(status.reason)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            } else {
                HStack(spacing: 10) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                    Text(coordinator.isGuardianInstalled
                         ? "内置断网保护已授权，点击右上角「启用内置断网保护」启动。"
                         : "断网保护已内置在应用内（无需安装系统服务）。首次点击右上角授权后，关闭 VPN 时将阻断所选受管应用（按路径与进程名匹配），其他应用保持正常联网。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .padding(16)
        .background(.background.secondary)
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    private var healthCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("看门狗健康巡检")
                    .font(.title3.weight(.semibold))
                Spacer()
                if !coordinator.health.rulePlacedTop || coordinator.health.dnsRespectRules == false {
                    Button {
                        Task { await coordinator.repairClashConfig() }
                    } label: {
                        if coordinator.isRepairingFlClash {
                            ProgressView().controlSize(.small)
                        } else {
                            Label("一键修复 \(coordinator.settings.accessMode.clientDisplayName) 配置", systemImage: "wrench.and.screwdriver.fill")
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.orange)
                    .disabled(coordinator.isRepairingFlClash)
                }
                Button("立即检查") {
                    Task { await coordinator.refreshWatchdog(forceDelayCheck: true) }
                }
                Button("刷新规则集") {
                    Task { await coordinator.syncRulesAndRefresh() }
                }
                .buttonStyle(.borderedProminent)
            }

            if coordinator.health.items.isEmpty {
                Text("正在等待首次检查结果…")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(coordinator.health.items) { item in
                    HStack(spacing: 10) {
                        Image(systemName: item.passed ? "checkmark.circle.fill" : (item.severity == .warning ? "exclamationmark.triangle.fill" : "xmark.octagon.fill"))
                            .foregroundStyle(item.passed ? .green : (item.severity == .warning ? .yellow : .red))
                        VStack(alignment: .leading, spacing: 2) {
                            Text(item.title)
                                .font(.subheadline.weight(.medium))
                            Text(item.message)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                    }
                    Divider()
                }
            }
        }
        .padding(16)
        .background(.background.secondary)
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    private var egressProbeCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("出口 IP 探针")
                    .font(.headline)
                Spacer()
                Button {
                    Task { await coordinator.runEgressProbe() }
                } label: {
                    if coordinator.isRunningEgressProbe {
                        ProgressView().controlSize(.small)
                    } else {
                        Text("运行探针")
                    }
                }
                .disabled(coordinator.isRunningEgressProbe)
            }

            Text("通过独立 EgressProbe 进程（禁用系统代理，强制命中置顶规则走 WireGuard）检测真实公网出口 IP。")
                .font(.caption)
                .foregroundStyle(.secondary)

            if let res = coordinator.lastEgressProbe {
                Divider()
                if let ip = res.ip {
                    let expected = coordinator.settings.expectedEgressIP.trimmingCharacters(in: .whitespacesAndNewlines)
                    let matches = expected.isEmpty || expected == ip
                    HStack {
                        Text("实测出口 IP:")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text(ip)
                            .font(.system(.body, design: .monospaced).weight(.semibold))
                            .foregroundStyle(matches ? .green : .red)
                    }
                    Text("数据源: \(res.provider ?? "-") · 耗时: \(res.latencyMs) ms · 预期: \(expected.isEmpty ? "未设置" : expected)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    Text("探测失败: \(res.error ?? "未知错误")")
                        .font(.caption)
                        .foregroundStyle(.red)
                }
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.background.secondary)
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    private var bypassInspectorCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("旁路直连巡检 (lsof)")
                    .font(.headline)
                Spacer()
                Button {
                    Task { await coordinator.runBypassInspection(recordAlerts: true) }
                } label: {
                    if coordinator.isRunningBypassScan {
                        ProgressView().controlSize(.small)
                    } else {
                        Text("立即巡检")
                    }
                }
                .disabled(coordinator.isRunningBypassScan)
            }

            Text("扫描已开启受管应用的 socket，检查是否存在绑定物理网卡而非 Clash TUN 地址的疑似旁路直连。")
                .font(.caption)
                .foregroundStyle(.secondary)

            Divider()

            if coordinator.bypassSuspects.isEmpty {
                Label("未发现疑似绕过 TUN 的直连 socket", systemImage: "checkmark.shield")
                    .font(.caption)
                    .foregroundStyle(.green)
            } else {
                ForEach(coordinator.bypassSuspects.prefix(10)) { suspect in
                    VStack(alignment: .leading, spacing: 2) {
                        Text("\(suspect.appName ?? suspect.command) (PID \(suspect.pid)) · \(suspect.protocolName) \(suspect.state)")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(.red)
                        Text("\(suspect.localEndpoint) -> \(suspect.remoteEndpoint)")
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(.secondary)
                    }
                    Divider()
                }
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.background.secondary)
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    private var alertsLogCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("告警日志 (\(coordinator.alerts.count))")
                    .font(.headline)
                Spacer()
                Button("清空日志", role: .destructive) {
                    Task { await coordinator.clearAllAlerts() }
                }
                .disabled(coordinator.alerts.isEmpty)
            }

            if coordinator.alerts.isEmpty {
                Text("暂无告警记录")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(coordinator.alerts.prefix(80)) { alert in
                    HStack(alignment: .top, spacing: 10) {
                        Text(alert.type.displayName)
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Color.red.opacity(0.14))
                            .foregroundStyle(.red)
                            .clipShape(Capsule())
                            .frame(width: 115, alignment: .leading)

                        Text(alert.ts.formatted(date: .abbreviated, time: .standard))
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                            .frame(width: 130, alignment: .leading)

                        Text(alert.detail)
                            .font(.caption)
                            .textSelection(.enabled)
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
