import AppKit
import RouteGuardCore
import SwiftUI

struct SettingsView: View {
    @Bindable var coordinator: AppCoordinator

    @State private var draftSettings = AppSettings()
    @State private var draftSecret = ""
    @State private var loaded = false
    @State private var isSyncingDraft = false
    @State private var confirmRevokeGuardian = false
    @State private var snippetKind = 0

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                connectionSection
                ruleAndKillSwitchSection
                overrideSnippetSection
            }
            .padding(20)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        .onAppear {
            syncDraftFromCoordinator()
            snippetKind = (coordinator.settings.accessMode == .vergeController) ? 1 : 0
        }
        .onChange(of: coordinator.settings) { _, _ in
            syncDraftFromCoordinator()
        }
        .onChange(of: draftSettings.accessMode) { _, newMode in
            guard loaded, !isSyncingDraft else { return }
            switch newMode {
            case .flClashController:
                snippetKind = 0
                if let discovered = ClashConfigDiscovery.discover(preferredMode: .flClashController),
                   discovered.accessMode == .flClashController {
                    draftSettings.clashAPIURL = discovered.controllerURL
                    draftSecret = discovered.secret
                    draftSettings.ruleProviderPath = FlClashConfigPatcher.safeRuleProviderPath(for: draftSettings)
                    draftSettings.blockRuleProviderPath = FlClashConfigPatcher.safeBlockRuleProviderPath(for: draftSettings)
                }
            case .vergeController:
                snippetKind = 1
                if let discovered = ClashConfigDiscovery.discover(preferredMode: .vergeController),
                   discovered.accessMode == .vergeController {
                    draftSettings.clashAPIURL = discovered.controllerURL
                    draftSecret = discovered.secret
                    draftSettings.ruleProviderPath = ClashVergeConfigPatcher.safeRuleProviderPath(for: draftSettings)
                    draftSettings.blockRuleProviderPath = ClashVergeConfigPatcher.safeBlockRuleProviderPath(for: draftSettings)
                }
            case .standaloneCore:
                snippetKind = 2
            }
        }
    }

    private var connectionSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("Clash 内核接入")
                    .font(.title3.weight(.semibold))
                Spacer()
                Button("从本机 \(draftSettings.accessMode.clientDisplayName) 自动读取") {
                    Task {
                        await coordinator.autoDiscoverClashConfig(preferredMode: draftSettings.accessMode)
                        syncDraftFromCoordinator()
                    }
                }
                Button("保存并应用") {
                    Task {
                        var toSave = draftSettings
                        toSave.masterEnabled = coordinator.settings.masterEnabled
                        toSave.blockAllManaged = coordinator.settings.blockAllManaged
                        toSave.onboardingCompleted = coordinator.settings.onboardingCompleted
                        await coordinator.saveSettings(toSave, secret: draftSecret)
                    }
                }
                .buttonStyle(.borderedProminent)
            }

            Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 10) {
                GridRow {
                    Text("接入模式").foregroundStyle(.secondary)
                    Picker("", selection: $draftSettings.accessMode) {
                        ForEach(AccessMode.allCases) { mode in
                            Text(mode.displayName).tag(mode)
                        }
                    }
                    .labelsHidden()
                    .frame(width: 260)
                }

                GridRow {
                    Text("控制接口地址").foregroundStyle(.secondary)
                    TextField("http://127.0.0.1:9090 或 unix:///.../verge-mihomo.sock", text: $draftSettings.clashAPIURL)
                        .textFieldStyle(.roundedBorder)
                }

                GridRow {
                    Text("API Secret (存 Keychain)").foregroundStyle(.secondary)
                    SecureField("留空表示无密钥", text: $draftSecret)
                        .textFieldStyle(.roundedBorder)
                }

                GridRow {
                    Text("WireGuard 出站名").foregroundStyle(.secondary)
                    HStack {
                        if !coordinator.availableProxies.isEmpty {
                            Picker("", selection: $draftSettings.wgOutboundName) {
                                Text("请选择出站").tag("")
                                ForEach(coordinator.availableProxies) { proxy in
                                    Text("\(proxy.name) [\(proxy.type)]\(proxy.isFallbackOrGroup ? " ⚠策略组" : "")")
                                        .tag(proxy.name)
                                }
                            }
                            .labelsHidden()
                            .frame(width: 280)
                        } else {
                            TextField("例如 US-Oregon-WG", text: $draftSettings.wgOutboundName)
                                .textFieldStyle(.roundedBorder)
                        }
                        Button("读取出站") {
                            Task {
                                var toSave = draftSettings
                                toSave.masterEnabled = coordinator.settings.masterEnabled
                                toSave.blockAllManaged = coordinator.settings.blockAllManaged
                                toSave.onboardingCompleted = coordinator.settings.onboardingCompleted
                                await coordinator.saveSettings(toSave, secret: draftSecret)
                                await coordinator.refreshAvailableProxies()
                            }
                        }
                    }
                }

                GridRow {
                    Text("预期出口 IP").foregroundStyle(.secondary)
                    TextField("例如 1.2.3.4（用于出口探针比对）", text: $draftSettings.expectedEgressIP)
                        .textFieldStyle(.roundedBorder)
                }
            }

            if let selectedProxy = coordinator.availableProxies.first(where: { $0.name == draftSettings.wgOutboundName }),
               selectedProxy.isFallbackOrGroup {
                Label("警告：'\(selectedProxy.name)' 是可回退策略组 (\(selectedProxy.type))，必须直接选择具体的 WireGuard 出站本身。", systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(.red)
            }
        }
        .padding(16)
        .background(.background.secondary)
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    private var ruleAndKillSwitchSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("规则与断线保护 (Kill Switch)")
                .font(.title3.weight(.semibold))

            Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 10) {
                GridRow {
                    Text("规则集名称").foregroundStyle(.secondary)
                    TextField("managed-apps", text: $draftSettings.ruleProviderName)
                        .textFieldStyle(.roundedBorder)
                }

                GridRow {
                    Text("规则集文件路径").foregroundStyle(.secondary)
                    TextField("", text: $draftSettings.ruleProviderPath)
                        .textFieldStyle(.roundedBorder)
                        .font(.system(.caption, design: .monospaced))
                }

                GridRow {
                    Text("线路保护失效时（VPN 关闭 / 内核退出 / 规则失效）").foregroundStyle(.secondary)
                    Picker("", selection: $draftSettings.onCoreDown) {
                        ForEach(CoreDownAction.allCases) { action in
                            Text(action.displayName).tag(action)
                        }
                    }
                    .labelsHidden()
                    .frame(width: 340)
                }
            }

            Text("推荐「守护断网保护」：开启 VPN 时受管应用全部强制走指定线路；关闭或未启动 VPN 时，内置断网引擎按路径+进程名识别所选应用并阻断其直连（应用保持打开且不冻结界面），其他应用继续正常使用本地网络。注：仅使用应用分流与流量统计无需任何管理员权限。")
                .font(.caption)
                .foregroundStyle(.secondary)

            Divider()

            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text("内置无 VPN 断网保护引擎")
                            .font(.subheadline.weight(.medium))
                        if let gStatus = coordinator.guardianStatus {
                            Text(gStatus.mode.displayName)
                                .font(.caption2.weight(.semibold))
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background((gStatus.mode == .blocking ? Color.purple : Color.green).opacity(0.15))
                                .foregroundStyle(gStatus.mode == .blocking ? .purple : .green)
                                .clipShape(Capsule())
                        } else {
                            Text(coordinator.isGuardianInstalled ? "已授权（待启动）" : "需首次授权")
                                .font(.caption2.weight(.semibold))
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.orange.opacity(0.15))
                                .foregroundStyle(.orange)
                                .clipShape(Capsule())
                        }
                    }
                    Text(coordinator.guardianStatus?.reason ?? "已直接内置在 RouteGuard.app 内（无需安装后台服务，随应用启动与退出）。仅首次使用时需 macOS 管理员授权以接管所选应用的虚拟网卡流量。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                Spacer()

                if coordinator.isGuardianInstalled {
                    Button("撤销授权", role: .destructive) {
                        confirmRevokeGuardian = true
                    }
                    .disabled(coordinator.isInstallingGuardian)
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
            .alert("撤销内置断网保护授权？", isPresented: $confirmRevokeGuardian) {
                Button("取消", role: .cancel) {}
                Button("确认撤销", role: .destructive) {
                    Task { await coordinator.revokeBuiltInGuardian() }
                }
            } message: {
                Text("将停止内置断网引擎并移除系统目录中的已授权二进制文件；之后如需重新启用，可再次点击授权。")
            }

            Toggle("启用 RouteGuard 管控（关闭后全部受管应用恢复 Clash 默认路由）", isOn: Binding(
                get: { coordinator.settings.masterEnabled },
                set: { val in Task { await coordinator.toggleMasterEnabled(val) } }
            ))
            Toggle("放行局域网访问（打印机、NAS 等私网 IP 置前）", isOn: $draftSettings.allowLAN)
            Toggle("开机自动启动（需以 .app 包运行）", isOn: $draftSettings.launchAtLogin)
        }
        .padding(16)
        .background(.background.secondary)
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    private var overrideSnippetSection: some View {
        let snippet: String = {
            switch snippetKind {
            case 0: return OverrideSnippetGenerator.flClashJavaScript(settings: draftSettings)
            case 1: return OverrideSnippetGenerator.clashVergeMergeYAML(settings: draftSettings)
            default: return OverrideSnippetGenerator.mihomoSnippetYAML(settings: draftSettings)
            }
        }()

        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("一次性客户端覆写片段")
                    .font(.title3.weight(.semibold))
                Spacer()
                Picker("", selection: $snippetKind) {
                    Text("FlClash JS 脚本").tag(0)
                    Text("Clash Verge Merge").tag(1)
                    Text("Mihomo YAML").tag(2)
                }
                .pickerStyle(.segmented)
                .frame(width: 340)

                Button("复制代码") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(snippet, forType: .string)
                    coordinator.lastActionMessage = "已复制覆写片段到剪贴板"
                }
            }

            Text("将以下一次性覆写配置写入 Clash 客户端后，订阅更新时置顶规则与规则集不会丢失，后续均由 RouteGuard 自动热更新规则文件。")
                .font(.caption)
                .foregroundStyle(.secondary)

            ScrollView {
                Text(snippet)
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(10)
            }
            .frame(height: 220)
            .background(Color.black.opacity(0.05))
            .clipShape(RoundedRectangle(cornerRadius: 8))
        }
        .padding(16)
        .background(.background.secondary)
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    private func syncDraftFromCoordinator() {
        isSyncingDraft = true
        defer { isSyncingDraft = false }
        draftSettings = coordinator.settings
        draftSecret = coordinator.apiSecret
        loaded = true
    }
}
