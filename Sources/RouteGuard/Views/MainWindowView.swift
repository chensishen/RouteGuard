import AppKit
import RouteGuardCore
import SwiftUI

enum MainTab: String, CaseIterable, Identifiable {
    case apps = "应用"
    case stats = "统计"
    case diagnostics = "验证与告警"
    case settings = "设置"

    var id: String { rawValue }

    var symbol: String {
        switch self {
        case .apps: return "app.badge.checkmark"
        case .stats: return "chart.bar.xaxis"
        case .diagnostics: return "checkmark.shield"
        case .settings: return "gearshape"
        }
    }

    var subtitle: String {
        switch self {
        case .apps: return "管理需要强制走 WireGuard 的应用"
        case .stats: return "按应用统计流量与出站"
        case .diagnostics: return "健康巡检、出口探针与告警"
        case .settings: return "内核接入、规则与断线保护"
        }
    }
}

struct MainWindowView: View {
    @Bindable var coordinator: AppCoordinator
    @State private var selectedTab: MainTab = .apps
    @State private var dismissedRelocationBanner = false
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        HStack(spacing: 0) {
            sidebarView
                .frame(width: 200)
                .frame(maxHeight: .infinity)
                .background(.background.secondary)

            Divider()

            VStack(spacing: 0) {
                headerBar
                Divider()

                if coordinator.bundleEnvironment.requiresRelocationToApplications && !dismissedRelocationBanner {
                    relocationBanner
                }

                if coordinator.isGuardianUpdateNeeded && coordinator.settings.onCoreDown == .blockNetwork {
                    guardianUpdateBanner
                }

                if !coordinator.settings.masterEnabled {
                    HStack(spacing: 10) {
                        Image(systemName: "pause.circle.fill")
                            .foregroundStyle(.orange)
                        Text("RouteGuard 管控已暂停，受管应用当前按 Clash 默认规则联网。")
                            .font(.caption.weight(.medium))
                        Spacer()
                        Button("恢复管控") {
                            Task { await coordinator.toggleMasterEnabled(true) }
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 8)
                    .background(Color.orange.opacity(0.12))
                } else if !coordinator.settings.lineEnabled || coordinator.isLineDownBlocked {
                    HStack(spacing: 10) {
                        Image(systemName: "wifi.slash")
                            .foregroundStyle(.white)
                        Text(coordinator.isLineDownBlocked
                             ? "指定线路「\(coordinator.settings.wgOutboundName)」不可用，已自动对所有受管应用断网 (REJECT)，线路恢复后自动重连。"
                             : "专属线路「\(coordinator.settings.wgOutboundName)」已关闭：所有受管应用已断网 (REJECT)，不会回退本地线路，界面可正常操作。")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(.white)
                        Spacer()
                        if !coordinator.settings.lineEnabled {
                            Button("重新开启线路") {
                                Task { await coordinator.toggleLineEnabled(true) }
                            }
                            .buttonStyle(.bordered)
                            .tint(.white)
                            .controlSize(.small)
                        }
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 9)
                    .background(Color.purple)
                }

                if coordinator.isProtectionLost {
                    protectionLostBanner
                }

                if let error = coordinator.lastErrorMessage {
                    bannerView(text: error, isError: true) {
                        coordinator.lastErrorMessage = nil
                    }
                } else if let info = coordinator.lastActionMessage {
                    bannerView(text: info, isError: false) {
                        coordinator.lastActionMessage = nil
                    }
                }

                contentArea
                    .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var sidebarView: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Image(systemName: "shield.checkered")
                    .font(.title3)
                    .foregroundStyle(statusColor)
                Text("RouteGuard")
                    .font(.headline.weight(.semibold))
            }
            .padding(.horizontal, 14)
            .padding(.top, 16)
            .padding(.bottom, 10)

            VStack(spacing: 4) {
                ForEach(MainTab.allCases) { tab in
                    let isSelected = (selectedTab == tab)
                    Button {
                        selectedTab = tab
                    } label: {
                        HStack(spacing: 10) {
                            Image(systemName: tab.symbol)
                                .frame(width: 18)
                                .foregroundStyle(isSelected ? Color.accentColor : .secondary)
                            Text(tab.rawValue)
                                .font(.subheadline.weight(isSelected ? .semibold : .regular))
                                .foregroundStyle(isSelected ? .primary : .secondary)
                            Spacer()
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 8)
                        .background(
                            RoundedRectangle(cornerRadius: 8)
                                .fill(isSelected ? Color.accentColor.opacity(0.15) : Color.clear)
                        )
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.horizontal, 10)

            Spacer()

            Divider()
            statusFooter
        }
    }

    private var headerBar: some View {
        HStack(spacing: 14) {
            VStack(alignment: .leading, spacing: 2) {
                Text(selectedTab.rawValue)
                    .font(.title2.weight(.semibold))
                Text(selectedTab.subtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Spacer()

            statusCapsule

            Toggle("总管控", isOn: Binding(
                get: { coordinator.settings.masterEnabled },
                set: { val in Task { await coordinator.toggleMasterEnabled(val) } }
            ))
            .toggleStyle(.switch)
            .controlSize(.small)
            .help("开启：RouteGuard 管控所选应用；关闭：释放全部断网保护，允许所有应用正常使用本地网络")

            Toggle("专属线路", isOn: Binding(
                get: { coordinator.settings.lineEnabled },
                set: { val in Task { await coordinator.toggleLineEnabled(val) } }
            ))
            .toggleStyle(.switch)
            .controlSize(.small)
            .disabled(!coordinator.settings.masterEnabled)
            .help("开启：所有受管应用强制走指定线路；关闭：所有受管应用立即断网 (REJECT)，绝不回退本地线路")

            Button {
                Task { await coordinator.syncRulesAndRefresh() }
            } label: {
                Label("刷新规则", systemImage: "arrow.triangle.2.circlepath")
            }
            .controlSize(.small)

            Button {
                openWindow(id: "onboarding")
            } label: {
                Label("配置向导", systemImage: "wand.and.stars")
            }
            .controlSize(.small)
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 14)
    }

    private var statusCapsule: some View {
        let vpnIsUp = coordinator.health.coreReachable && coordinator.health.tunEnabled
        let label: String
        if !coordinator.settings.masterEnabled {
            label = "已暂停"
        } else if coordinator.isProtectionLost {
            if vpnIsUp {
                label = coordinator.isGuardianProtectingOfflineApps ? "VPN 已开 · 规则未生效" : "VPN 已开 · 保护失效"
            } else {
                label = coordinator.isGuardianProtectingOfflineApps ? "VPN 已关 · 守护断网中" : "VPN 已关 · 保护失效"
            }
        } else if !coordinator.settings.lineEnabled || coordinator.isLineDownBlocked {
            label = "线路已关 · 断网中"
        } else {
            label = coordinator.health.level.displayName
        }
        return HStack(spacing: 6) {
            Circle()
                .fill(statusColor)
                .frame(width: 7, height: 7)
            Text(label)
                .font(.caption.weight(.medium))
        }
        .padding(.horizontal, 9)
        .padding(.vertical, 4)
        .background(statusColor.opacity(0.12))
        .foregroundStyle(statusColor)
        .clipShape(Capsule())
    }

    private var protectionLostBanner: some View {
        let action = coordinator.settings.onCoreDown
        let guardianActive = coordinator.isGuardianProtectingOfflineApps
        let vpnIsUp = coordinator.health.coreReachable && coordinator.health.tunEnabled
        let clientName = coordinator.settings.accessMode.clientDisplayName
        let message: String
        switch action {
        case .blockNetwork:
            if guardianActive {
                if vpnIsUp {
                    message = "检测到 \(clientName) VPN 已开启，但受管规则尚未生效（\(coordinator.protectionLostReason ?? "规则未置顶")）。内置断网保护已暂时阻断受管应用防泄漏，点击右侧「一键修复」立即恢复专属线路。"
                } else {
                    message = "VPN 已关闭或未启动（\(coordinator.protectionLostReason ?? "TUN 未运行")）。内置断网保护已阻断所选受管应用（其他应用正常使用本地网络）；开启 VPN 后自动恢复专属线路。"
                }
            } else if vpnIsUp {
                message = "检测到 \(clientName) VPN 已开启，但受管规则尚未生效（\(coordinator.protectionLostReason ?? "规则未置顶")）。建议点击右侧一键修复配置，并启用内置断网保护。"
            } else {
                message = "VPN 已关闭或未启动（\(coordinator.protectionLostReason ?? "TUN 未运行")）。内置断网保护尚未启动，请点击右侧按钮启用（无需安装，仅首次需管理员授权）。"
            }
        case .quit:
            message = "线路保护失效：\(coordinator.protectionLostReason ?? "VPN 未运行")。已自动退出受管应用以防本地直连泄漏；恢复 \(clientName) VPN（Rule 模式）后即可正常打开。"
        case .disconnectOnly:
            message = "线路保护失效：\(coordinator.protectionLostReason ?? "线路异常")。已断开受管 Clash 连接（未冻结界面）；如需无 VPN 彻底断网，请在设置中切换为「守护断网保护」。"
        case .freeze:
            message = "线路保护失效：\(coordinator.protectionLostReason ?? "线路异常")。已冻结受管应用进程，恢复后自动解冻。"
        }
        let bannerColor: Color = (action == .blockNetwork && guardianActive) ? .purple : .red
        let iconName = (action == .blockNetwork && guardianActive) ? "lock.shield.fill" : "xmark.shield.fill"
        return HStack(spacing: 10) {
            Image(systemName: iconName)
                .foregroundStyle(.white)
            Text(message)
                .font(.caption.weight(.medium))
                .foregroundStyle(.white)
            Spacer()
            if vpnIsUp {
                Button {
                    Task { await coordinator.repairClashConfig() }
                } label: {
                    if coordinator.isRepairingFlClash {
                        ProgressView().controlSize(.small)
                    } else {
                        Text("一键修复 \(clientName) 配置")
                    }
                }
                .buttonStyle(.bordered)
                .tint(.white)
                .controlSize(.small)
                .disabled(coordinator.isRepairingFlClash)
            }
            if action == .blockNetwork && !guardianActive {
                Button {
                    Task { await coordinator.enableBuiltInGuardian() }
                } label: {
                    if coordinator.isInstallingGuardian {
                        ProgressView().controlSize(.small)
                    } else {
                        Text("启用内置断网保护")
                    }
                }
                .buttonStyle(.bordered)
                .tint(.white)
                .controlSize(.small)
                .disabled(coordinator.isInstallingGuardian)
            } else if action != .blockNetwork && (action != .disconnectOnly || coordinator.health.frozenPIDCount > 0) {
                Button(action == .quit ? "临时放行（允许打开）" : "放行直到恢复") {
                    coordinator.resumeAllFrozen()
                }
                .buttonStyle(.bordered)
                .tint(.white)
                .controlSize(.small)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(bannerColor)
    }

    @ViewBuilder
    private var contentArea: some View {
        switch selectedTab {
        case .apps:
            AppsView(coordinator: coordinator)
        case .stats:
            StatsView(coordinator: coordinator)
        case .diagnostics:
            DiagnosticsView(coordinator: coordinator)
        case .settings:
            SettingsView(coordinator: coordinator)
        }
    }

    private var statusFooter: some View {
        let vpnIsUp = coordinator.health.coreReachable && coordinator.health.tunEnabled
        let tunLabel = coordinator.health.tunDevice.isEmpty ? "TUN" : coordinator.health.tunDevice
        return VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Circle()
                    .fill(statusColor)
                    .frame(width: 8, height: 8)
                Text(coordinator.isProtectionLost
                     ? (coordinator.isGuardianProtectingOfflineApps
                        ? (vpnIsUp ? "规则未生效（守护保护中）" : "守护断网保护中")
                        : "线路保护失效")
                     : coordinator.health.level.displayName)
                    .font(.caption.weight(.medium))
            }
            Text("VPN: \(vpnIsUp ? "已开启 (\(tunLabel))" : (coordinator.health.coreReachable ? "TUN 已停止" : "已关闭"))")
                .font(.caption2)
                .foregroundStyle(vpnIsUp ? Color.green : Color.secondary)
                .lineLimit(1)
            if !coordinator.settings.wgOutboundName.isEmpty {
                Text("线路: \(coordinator.settings.wgOutboundName)")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            if let gStatus = coordinator.guardianStatus {
                Text("守护: \(gStatus.mode.displayName)")
                    .font(.caption2)
                    .foregroundStyle(gStatus.mode == .blocking ? .purple : .secondary)
                    .lineLimit(1)
            } else if coordinator.settings.onCoreDown == .blockNetwork {
                Text(coordinator.isGuardianInstalled ? "内置保护: 待启动" : "内置保护: 需首次授权")
                    .font(.caption2)
                    .foregroundStyle(.orange)
                    .lineLimit(1)
            }
            if coordinator.isProtectionLost {
                if let reason = coordinator.protectionLostReason {
                    Text(reason)
                        .font(.caption2)
                        .foregroundStyle(coordinator.isGuardianProtectingOfflineApps ? .purple : .red)
                        .lineLimit(3)
                }
                if coordinator.settings.onCoreDown == .blockNetwork && !coordinator.isGuardianProtectingOfflineApps {
                    Button("启用内置保护") {
                        Task { await coordinator.enableBuiltInGuardian() }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.purple)
                    .controlSize(.small)
                    .disabled(coordinator.isInstallingGuardian)
                } else if coordinator.settings.onCoreDown != .blockNetwork && (coordinator.settings.onCoreDown != .disconnectOnly || coordinator.health.frozenPIDCount > 0) {
                    Button(coordinator.settings.onCoreDown == .quit ? "临时放行（允许打开）" : "放行直到恢复") {
                        coordinator.resumeAllFrozen()
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.orange)
                    .controlSize(.small)
                }
            } else if coordinator.health.frozenPIDCount > 0 {
                Button("解冻 \(coordinator.health.frozenPIDCount) 个进程") {
                    coordinator.resumeAllFrozen()
                }
                .buttonStyle(.borderedProminent)
                .tint(.orange)
                .controlSize(.small)
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var guardianUpdateBanner: some View {
        HStack(spacing: 10) {
            Image(systemName: "arrow.triangle.2.circlepath.circle.fill")
                .foregroundStyle(.orange)
            Text("内置无 VPN 断网保护引擎有新版本（修复孤儿进程残留、401 端口冲突与离线放行），请点击右侧更新并清理旧进程。")
                .font(.caption.weight(.medium))
            Spacer()
            Button {
                Task { await coordinator.enableBuiltInGuardian() }
            } label: {
                if coordinator.isInstallingGuardian {
                    ProgressView().controlSize(.small)
                } else {
                    Text("立即更新内置保护")
                }
            }
            .buttonStyle(.borderedProminent)
            .tint(.orange)
            .controlSize(.small)
            .disabled(coordinator.isInstallingGuardian)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
        .background(Color.orange.opacity(0.14))
    }

    private var relocationBanner: some View {
        HStack(spacing: 10) {
            Image(systemName: "arrow.up.doc.fill")
                .foregroundStyle(.orange)
            Text("RouteGuard 当前正在磁盘映像或临时隔离目录中运行，关闭后应用会随之消失，且无法开启开机自启。建议将其拖入「应用程序」文件夹；其余功能（含内置断网保护）可直接使用。")
                .font(.caption.weight(.medium))
            Spacer()
            Button("打开应用程序文件夹") {
                NSWorkspace.shared.open(URL(fileURLWithPath: "/Applications"))
            }
            .buttonStyle(.borderedProminent)
            .tint(.orange)
            .controlSize(.small)
            Button {
                dismissedRelocationBanner = true
            } label: {
                Image(systemName: "xmark")
                    .font(.caption2)
            }
            .buttonStyle(.borderless)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
        .background(Color.orange.opacity(0.14))
    }

    private func bannerView(text: String, isError: Bool, onDismiss: @escaping () -> Void) -> some View {
        HStack {
            Image(systemName: isError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                .foregroundStyle(isError ? .red : .green)
            Text(text)
                .font(.caption)
                .lineLimit(2)
            Spacer()
            Button {
                onDismiss()
            } label: {
                Image(systemName: "xmark")
                    .font(.caption2)
            }
            .buttonStyle(.borderless)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
        .background(isError ? Color.red.opacity(0.1) : Color.green.opacity(0.08))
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
}
