import AppKit
import RouteGuardCore
import SwiftUI
import UniformTypeIdentifiers

struct AppsView: View {
    @Bindable var coordinator: AppCoordinator
    @State private var selectedAppID: String?
    @State private var isDropTargeted = false

    var body: some View {
        HStack(spacing: 0) {
            leftListPane
                .frame(width: 340)
                .frame(maxHeight: .infinity)

            Divider()

            rightDetailPane
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .task(id: coordinator.apps.map(\.id)) {
            if let current = selectedAppID, coordinator.apps.contains(where: { $0.id == current }) {
                return
            }
            selectedAppID = coordinator.apps.first?.id
        }
    }

    private var leftListPane: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text("受管应用 (\(coordinator.apps.count))")
                        .font(.headline)
                    Spacer()
                    Button {
                        coordinator.pickAndAddApplication()
                    } label: {
                        Label("添加应用", systemImage: "plus")
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                }

                Text("所有已开启的应用统一强制走指定线路；关闭线路或线路失效时全部自动断网（不冻结界面）")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .padding(14)

            Divider()

            if coordinator.apps.isEmpty {
                ContentUnavailableView {
                    Label("暂无受管应用", systemImage: "app.dashed")
                } description: {
                    Text("点击右上角「添加应用」，或将 /Applications 中的 .app 拖入此区域。")
                } actions: {
                    Button("选择 .app") {
                        coordinator.pickAndAddApplication()
                    }
                    .buttonStyle(.borderedProminent)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVStack(spacing: 4) {
                        ForEach(coordinator.apps) { app in
                            appRow(app)
                                .contextMenu {
                                    Button("断开当前连接") {
                                        Task { await coordinator.closeActiveConnections(for: app) }
                                    }
                                    Button("重启应用") {
                                        Task { await coordinator.restartApp(app) }
                                    }
                                    .disabled(coordinator.isProtectionLost && !coordinator.isGuardianProtectingOfflineApps)
                                    Button("在 Finder 中显示") {
                                        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: app.bundlePath)])
                                    }
                                    Divider()
                                    Button("删除", role: .destructive) {
                                        Task { await coordinator.removeApp(app) }
                                    }
                                }
                        }
                    }
                    .padding(8)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .overlay {
            if isDropTargeted {
                RoundedRectangle(cornerRadius: 10)
                    .strokeBorder(Color.accentColor, style: StrokeStyle(lineWidth: 2, dash: [6]))
                    .background(Color.accentColor.opacity(0.08))
                    .padding(8)
            }
        }
        .dropDestination(for: URL.self) { urls, _ in
            let appURLs = urls.filter { $0.pathExtension.lowercased() == "app" }
            guard !appURLs.isEmpty else { return false }
            Task {
                for url in appURLs {
                    await coordinator.addApplication(at: url)
                }
            }
            return true
        } isTargeted: { targeted in
            isDropTargeted = targeted
        }
    }

    private func appRow(_ app: ManagedApp) -> some View {
        let state = coordinator.appEnforcementState(for: app)
        let today = coordinator.todaySummaries[app.id]
        let live = coordinator.liveStates[app.id]
        let hasBypass = coordinator.bypassSuspects.contains { $0.appID == app.id }
        let isSelected = (selectedAppID == app.id)

        return HStack(spacing: 10) {
            HStack(spacing: 10) {
                Image(nsImage: coordinator.appIcon(for: app))
                    .resizable()
                    .frame(width: 30, height: 30)

                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 5) {
                        Text(app.name)
                            .font(.subheadline.weight(.semibold))
                            .lineLimit(1)
                        statePill(state)
                        if hasBypass {
                            Text("检测到直连")
                                .font(.caption2.weight(.semibold))
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .background(Color.red.opacity(0.15))
                                .foregroundStyle(.red)
                                .clipShape(Capsule())
                        }
                    }

                    HStack(spacing: 6) {
                        Text("今日 \(DateFormatting.formatBytes(today?.totalBytes ?? 0))")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                        if let live, !live.currentOutbounds.isEmpty {
                            Text("· \(live.currentOutbounds.joined(separator: ", "))\(live.routedViaGroup && !live.hasOffRoute ? " (经策略组)" : "")")
                                .font(.caption2)
                                .foregroundStyle(live.hasOffRoute ? .red : (live.routedViaGroup ? .orange : .secondary))
                                .lineLimit(1)
                        }
                    }
                }
                Spacer(minLength: 4)
            }
            .contentShape(Rectangle())
            .onTapGesture {
                selectedAppID = app.id
            }

            Toggle("", isOn: Binding(
                get: { app.enabled },
                set: { newVal in
                    Task { await coordinator.toggleAppEnabled(app, enabled: newVal) }
                }
            ))
            .labelsHidden()
            .toggleStyle(.switch)
            .controlSize(.small)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .background(
            RoundedRectangle(cornerRadius: 8)
                .fill(isSelected ? Color.accentColor.opacity(0.14) : Color.clear)
        )
    }

    private func statePill(_ state: AppEnforcementState) -> some View {
        let color: Color
        switch state {
        case .enforced: color = .green
        case .blocked: color = .purple
        case .disabled: color = .secondary
        case .impaired: color = .red
        case .frozen: color = .orange
        }
        return Text(state.displayName)
            .font(.caption2.weight(.semibold))
            .padding(.horizontal, 5)
            .padding(.vertical, 1)
            .background(color.opacity(0.15))
            .foregroundStyle(color)
            .clipShape(Capsule())
    }

    @ViewBuilder
    private var rightDetailPane: some View {
        if let app = coordinator.apps.first(where: { $0.id == selectedAppID }) {
            AppDetailView(coordinator: coordinator, app: app)
                .id(app.id)
        } else {
            ContentUnavailableView(
                "选择一个受管应用",
                systemImage: "sidebar.right",
                description: Text("查看该应用的流量趋势、目标主机 Top 10、偏离记录与额外进程路径。")
            )
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }
}
