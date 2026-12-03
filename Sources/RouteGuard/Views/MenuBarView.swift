import AppKit
import RouteGuardCore
import SwiftUI

struct MenuBarView: View {
    @Bindable var coordinator: AppCoordinator
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            headerSection
            Divider()
            masterSwitchSection
            Divider()
            appsListSection
            Divider()
            footerActions
        }
        .padding(14)
        .frame(width: 350)
    }

    private var headerSection: some View {
        HStack(spacing: 10) {
            Circle()
                .fill(statusColor)
                .frame(width: 10, height: 10)

            VStack(alignment: .leading, spacing: 2) {
                Text(statusTitle)
                    .font(.headline)
                Text(statusSubtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }

            Spacer()

            if coordinator.health.frozenPIDCount > 0 {
                Button("解冻 (\(coordinator.health.frozenPIDCount))") {
                    coordinator.resumeAllFrozen()
                }
                .buttonStyle(.borderedProminent)
                .tint(.orange)
                .controlSize(.small)
            }
        }
    }

    private var masterSwitchSection: some View {
        let lineName = coordinator.settings.wgOutboundName.isEmpty ? "指定线路" : coordinator.settings.wgOutboundName
        return VStack(alignment: .leading, spacing: 8) {
            Toggle(isOn: Binding(
                get: { coordinator.settings.masterEnabled },
                set: { newValue in
                    Task { await coordinator.toggleMasterEnabled(newValue) }
                }
            )) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("RouteGuard 管控总开关")
                        .font(.subheadline.weight(.medium))
                    Text(coordinator.settings.masterEnabled
                         ? "已开启：受管应用受专属线路与断网保护约束"
                         : "已关闭：释放全部断网保护，受管应用恢复本地直连")
                        .font(.caption2)
                        .foregroundStyle(coordinator.settings.masterEnabled ? Color.secondary : Color.orange)
                }
            }
            .toggleStyle(.switch)

            Toggle(isOn: Binding(
                get: { coordinator.settings.lineEnabled },
                set: { newValue in
                    Task { await coordinator.toggleLineEnabled(newValue) }
                }
            )) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("专属线路（\(lineName)）")
                        .font(.subheadline.weight(.medium))
                    Text(!coordinator.settings.masterEnabled
                         ? "管控已暂停（所有受管应用已放行）"
                         : (coordinator.settings.lineEnabled
                            ? (coordinator.isLineDownBlocked
                               ? "线路不可用：已自动对所有受管应用断网"
                               : "开启中：所有受管应用强制走此线路")
                            : "已关闭：所有受管应用已断网 (REJECT)，不回退本地"))
                        .font(.caption2)
                        .foregroundStyle(!coordinator.settings.masterEnabled ? Color.secondary : (coordinator.settings.lineEnabled && !coordinator.isLineDownBlocked ? Color.secondary : Color.purple))
                }
            }
            .toggleStyle(.switch)
            .disabled(!coordinator.settings.masterEnabled)
        }
    }

    private var appsListSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("受管应用 (\(coordinator.apps.count))")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                Button {
                    NSApp.activate(ignoringOtherApps: true)
                    coordinator.pickAndAddApplication()
                } label: {
                    Label("添加", systemImage: "plus")
                        .font(.caption)
                }
                .buttonStyle(.borderless)
            }

            if coordinator.apps.isEmpty {
                Text("暂无受管应用，点击「添加」选择 .app 包")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .center)
                    .padding(.vertical, 12)
            } else {
                ScrollView {
                    VStack(spacing: 6) {
                        ForEach(coordinator.apps) { app in
                            menuBarAppRow(app)
                        }
                    }
                }
                .frame(maxHeight: 240)
            }
        }
    }

    private func menuBarAppRow(_ app: ManagedApp) -> some View {
        let state = coordinator.appEnforcementState(for: app)
        let today = coordinator.todaySummaries[app.id]
        let live = coordinator.liveStates[app.id]

        return HStack(spacing: 8) {
            Image(nsImage: coordinator.appIcon(for: app))
                .resizable()
                .frame(width: 24, height: 24)

            VStack(alignment: .leading, spacing: 1) {
                HStack(spacing: 6) {
                    Text(app.name)
                        .font(.subheadline)
                        .lineLimit(1)
                    stateBadge(state)
                }
                HStack(spacing: 8) {
                    Text("今日 \(DateFormatting.formatBytes(today?.totalBytes ?? 0))")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                    if let live, live.activeConnectionCount > 0 {
                        Text("\(live.activeConnectionCount) 连接")
                            .font(.caption2)
                            .foregroundStyle(live.hasOffRoute ? .red : .secondary)
                    }
                }
            }

            Spacer()

            Toggle("", isOn: Binding(
                get: { app.enabled },
                set: { newValue in
                    Task { await coordinator.toggleAppEnabled(app, enabled: newValue) }
                }
            ))
            .labelsHidden()
            .toggleStyle(.switch)
            .controlSize(.small)
        }
        .padding(.vertical, 3)
    }

    private func stateBadge(_ state: AppEnforcementState) -> some View {
        let color: Color
        switch state {
        case .enforced: color = .green
        case .blocked: color = .purple
        case .disabled: color = .secondary
        case .impaired: color = .red
        case .frozen: color = .orange
        }
        return Text(state.displayName)
            .font(.caption2.weight(.medium))
            .padding(.horizontal, 5)
            .padding(.vertical, 1)
            .background(color.opacity(0.15))
            .foregroundStyle(color)
            .clipShape(Capsule())
    }

    private var footerActions: some View {
        HStack {
            Button("打开主面板") {
                openWindow(id: "dashboard")
                DispatchQueue.main.async {
                    NSApp.activate(ignoringOtherApps: true)
                }
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.small)

            Button("向导") {
                openWindow(id: "onboarding")
                DispatchQueue.main.async {
                    NSApp.activate(ignoringOtherApps: true)
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.small)

            Spacer()

            Button("退出") {
                NSApp.terminate(nil)
            }
            .buttonStyle(.borderless)
            .foregroundStyle(.secondary)
            .controlSize(.small)
        }
    }

    private var statusColor: Color {
        if !coordinator.settings.masterEnabled {
            return .gray
        }
        if coordinator.isProtectionLost {
            return coordinator.isGuardianProtectingOfflineApps ? .purple : .red
        }
        if !coordinator.settings.lineEnabled || coordinator.isLineDownBlocked {
            return .purple
        }
        switch coordinator.health.level {
        case .healthy: return .green
        case .warning: return .yellow
        case .critical: return .red
        }
    }

    private var statusTitle: String {
        let vpnIsUp = coordinator.health.coreReachable && coordinator.health.tunEnabled
        if !coordinator.settings.masterEnabled {
            return "全局管控已暂停"
        }
        if coordinator.isProtectionLost && coordinator.isGuardianProtectingOfflineApps {
            return vpnIsUp ? "VPN 已开启（规则未生效 · 守护保护中）" : "VPN 未开启（守护断网中）"
        }
        if !coordinator.settings.lineEnabled {
            return "线路已关闭（受管应用断网）"
        }
        if coordinator.isLineDownBlocked {
            return "线路异常（已自动断网）"
        }
        return coordinator.health.level.displayName
    }

    private var statusSubtitle: String {
        let vpnIsUp = coordinator.health.coreReachable && coordinator.health.tunEnabled
        if coordinator.isProtectionLost && coordinator.isGuardianProtectingOfflineApps {
            return vpnIsUp
                ? "请打开主面板点击「一键修复配置」恢复专属线路"
                : "受管应用已断网防本地泄漏，应用保持打开"
        }
        if !coordinator.health.coreReachable {
            return "Clash 控制接口不可达"
        }
        if !coordinator.health.tunEnabled {
            return "TUN 未启用"
        }
        if !coordinator.health.rulePlacedTop {
            return coordinator.health.ruleStatusMessage
        }
        if let delay = coordinator.health.outboundDelayMs {
            return "Mihomo \(coordinator.health.coreVersion) · \(coordinator.settings.wgOutboundName) (\(delay) ms)"
        }
        return "Mihomo \(coordinator.health.coreVersion) · 规则在位"
    }
}
