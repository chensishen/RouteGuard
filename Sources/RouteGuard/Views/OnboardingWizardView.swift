import AppKit
import RouteGuardCore
import SwiftUI

struct OnboardingWizardView: View {
    @Bindable var coordinator: AppCoordinator
    @Environment(\.dismiss) private var dismiss

    @State private var step = 1
    @State private var accessMode: AccessMode = .flClashController
    @State private var apiURL = ""
    @State private var apiSecret = ""
    @State private var selectedOutbound = ""
    @State private var expectedIP = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack {
                Text("RouteGuard 首次配置向导")
                    .font(.title2.weight(.semibold))
                Spacer()
                Text("步骤 \(step) / 4")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }

            ProgressView(value: Double(step), total: 4)

            Divider()

            Group {
                switch step {
                case 1: step1ConnectCore
                case 2: step2CopyOverride
                case 3: step3VerifyRule
                default: step4RunProbe
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)

            Divider()

            HStack {
                if step > 1 {
                    Button("上一步") { step -= 1 }
                }
                Spacer()
                if step < 4 {
                    Button("下一步") {
                        if step == 1 {
                            Task {
                                await persistStep1DraftIfNeeded()
                                step += 1
                            }
                        } else {
                            step += 1
                        }
                    }
                    .buttonStyle(.borderedProminent)
                } else {
                    Button("完成向导") {
                        Task {
                            await coordinator.completeOnboarding()
                            dismiss()
                        }
                    }
                    .buttonStyle(.borderedProminent)
                }
            }
        }
        .padding(22)
        .onAppear {
            accessMode = coordinator.settings.accessMode
            apiURL = coordinator.settings.clashAPIURL
            apiSecret = coordinator.apiSecret
            selectedOutbound = coordinator.settings.wgOutboundName
            expectedIP = coordinator.settings.expectedEgressIP
        }
    }

    private var step1ConnectCore: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("1. 连接 FlClash / Clash Verge 内核并选择专属线路出站")
                .font(.headline)

            HStack {
                Picker("客户端", selection: $accessMode) {
                    Text("FlClash").tag(AccessMode.flClashController)
                    Text("Clash Verge").tag(AccessMode.vergeController)
                }
                .pickerStyle(.segmented)
                .frame(width: 220)

                Button("自动读取 \(accessMode.clientDisplayName) 配置") {
                    Task {
                        await coordinator.autoDiscoverClashConfig(preferredMode: accessMode)
                        accessMode = coordinator.settings.accessMode
                        apiURL = coordinator.settings.clashAPIURL
                        apiSecret = coordinator.apiSecret
                        selectedOutbound = coordinator.settings.wgOutboundName
                    }
                }
                Button("保存并测试连接") {
                    Task {
                        var updated = coordinator.settings
                        updated.accessMode = accessMode
                        updated.clashAPIURL = apiURL
                        updated.wgOutboundName = selectedOutbound
                        updated.expectedEgressIP = expectedIP
                        await coordinator.saveSettings(updated, secret: apiSecret)
                        await coordinator.refreshAvailableProxies()
                    }
                }
                .buttonStyle(.borderedProminent)
            }

            Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 8) {
                GridRow {
                    Text("控制接口地址").foregroundStyle(.secondary)
                    TextField("http://127.0.0.1:9090 或 unix:///.../verge-mihomo.sock", text: $apiURL)
                        .textFieldStyle(.roundedBorder)
                }
                GridRow {
                    Text("Secret (Keychain)").foregroundStyle(.secondary)
                    SecureField("可留空", text: $apiSecret)
                        .textFieldStyle(.roundedBorder)
                }
                GridRow {
                    Text("WireGuard 出站").foregroundStyle(.secondary)
                    Picker("", selection: $selectedOutbound) {
                        Text("请选择直连 WireGuard 出站").tag("")
                        ForEach(coordinator.availableProxies) { proxy in
                            Text("\(proxy.name) [\(proxy.type)]").tag(proxy.name)
                        }
                    }
                    .labelsHidden()
                }
                GridRow {
                    Text("预期出口 IP (可选)").foregroundStyle(.secondary)
                    TextField("例如 1.2.3.4", text: $expectedIP)
                        .textFieldStyle(.roundedBorder)
                }
            }

            HStack(spacing: 16) {
                Label(
                    coordinator.health.coreReachable ? "Mihomo \(coordinator.health.coreVersion) 已连接" : "尚未连接",
                    systemImage: coordinator.health.coreReachable ? "checkmark.circle.fill" : "xmark.circle"
                )
                .foregroundStyle(coordinator.health.coreReachable ? .green : .secondary)

                Label(
                    coordinator.health.tunEnabled ? "TUN 已启用 (\(coordinator.health.tunDevice))" : "TUN 未启用",
                    systemImage: coordinator.health.tunEnabled ? "checkmark.circle.fill" : "exclamationmark.triangle"
                )
                .foregroundStyle(coordinator.health.tunEnabled ? .green : .red)
            }
            .font(.caption)
        }
    }

    private var step2CopyOverride: some View {
        let previewSettings: AppSettings = {
            var s = coordinator.settings
            s.accessMode = accessMode
            s.clashAPIURL = apiURL
            s.wgOutboundName = selectedOutbound
            return s
        }()
        let clientName = accessMode.clientDisplayName
        let snippet = (accessMode == .vergeController)
            ? OverrideSnippetGenerator.clashVergeMergeYAML(settings: previewSettings)
            : OverrideSnippetGenerator.flClashJavaScript(settings: previewSettings)

        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("2. 将一次性覆写写入 \(clientName)（推荐一键写入）")
                    .font(.headline)
                Spacer()
                Button {
                    Task {
                        await persistStep1DraftIfNeeded()
                        await coordinator.repairClashConfig()
                    }
                } label: {
                    if coordinator.isRepairingFlClash {
                        ProgressView().controlSize(.small)
                    } else {
                        Text("一键自动写入并重载 \(clientName)")
                    }
                }
                .buttonStyle(.borderedProminent)
                .tint(.orange)
                .disabled(coordinator.isRepairingFlClash)

                Button(accessMode == .vergeController ? "复制 Merge 配置" : "复制 FlClash JS 脚本") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(snippet, forType: .string)
                    coordinator.lastActionMessage = "已复制 \(clientName) 覆写片段"
                }
                .buttonStyle(.bordered)
            }

            Text("该配置会定义 `\(previewSettings.ruleProviderName)` 规则集、将 `RULE-SET` 置顶指向 `\(selectedOutbound.isEmpty ? "专属线路出站" : selectedOutbound)`，并开启 `dns.respect-rules: true` 与关闭 IPv6。")
                .font(.caption)
                .foregroundStyle(.secondary)

            ScrollView {
                Text(snippet)
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(10)
            }
            .frame(height: 240)
            .background(Color.black.opacity(0.05))
            .clipShape(RoundedRectangle(cornerRadius: 8))
        }
    }

    private var step3VerifyRule: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("3. 创建规则集文件并验证置顶规则已生效")
                .font(.headline)

            Text("规则文件位置: \(coordinator.settings.ruleProviderPath)")
                .font(.system(.caption, design: .monospaced))
                .foregroundStyle(.secondary)

            HStack(spacing: 12) {
                Button("写入规则集并热更新验证") {
                    Task { await coordinator.syncRulesAndRefresh() }
                }
                .buttonStyle(.borderedProminent)

                if !coordinator.health.rulePlacedTop || coordinator.health.dnsRespectRules == false {
                    Button {
                        Task { await coordinator.repairClashConfig() }
                    } label: {
                        if coordinator.isRepairingFlClash {
                            ProgressView().controlSize(.small)
                        } else {
                            Text("一键自动写入并重载 \(accessMode.clientDisplayName)")
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.orange)
                    .disabled(coordinator.isRepairingFlClash)
                }
            }

            VStack(alignment: .leading, spacing: 8) {
                Label(
                    coordinator.health.rulePlacedTop ? "置顶规则校验通过" : "置顶规则尚未就绪",
                    systemImage: coordinator.health.rulePlacedTop ? "checkmark.circle.fill" : "exclamationmark.triangle.fill"
                )
                .foregroundStyle(coordinator.health.rulePlacedTop ? .green : .orange)

                Text(coordinator.health.ruleStatusMessage)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.background.secondary)
            .clipShape(RoundedRectangle(cornerRadius: 8))
        }
    }

    private var step4RunProbe: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("4. 运行出口探针确认真实出口 IP")
                .font(.headline)

            Text("探针自身路径会自动写入规则集并禁用系统代理，直接验证流量经 TUN 进入 WireGuard 出站后的公网出口 IP。")
                .font(.caption)
                .foregroundStyle(.secondary)

            Button {
                Task { await coordinator.runEgressProbe() }
            } label: {
                if coordinator.isRunningEgressProbe {
                    ProgressView().controlSize(.small)
                } else {
                    Text("立即运行出口探针")
                }
            }
            .buttonStyle(.borderedProminent)
            .disabled(coordinator.isRunningEgressProbe)

            if let res = coordinator.lastEgressProbe {
                VStack(alignment: .leading, spacing: 6) {
                    if let ip = res.ip {
                        HStack {
                            Text("出口 IP: \(ip)")
                                .font(.system(.title3, design: .monospaced).weight(.semibold))
                                .foregroundStyle(.green)
                            Spacer()
                            if coordinator.settings.expectedEgressIP != ip {
                                Button("设为预期出口 IP") {
                                    Task { await coordinator.setExpectedEgressIP(ip) }
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            } else {
                                Label("已设为预期 IP", systemImage: "checkmark.circle.fill")
                                    .font(.caption)
                                    .foregroundStyle(.green)
                            }
                        }
                        Text("查询源: \(res.provider ?? "-") · 耗时 \(res.latencyMs) ms")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        Text("探测失败: \(res.error ?? "未知错误")")
                            .font(.caption)
                            .foregroundStyle(.red)
                    }
                }
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(.background.secondary)
                .clipShape(RoundedRectangle(cornerRadius: 8))
            }
        }
    }

    private func persistStep1DraftIfNeeded() async {
        var updated = coordinator.settings
        let needsUpdate = updated.accessMode != accessMode
            || updated.clashAPIURL != apiURL
            || updated.wgOutboundName != selectedOutbound
            || updated.expectedEgressIP != expectedIP
            || coordinator.apiSecret != apiSecret
        guard needsUpdate else { return }
        updated.accessMode = accessMode
        updated.clashAPIURL = apiURL
        updated.wgOutboundName = selectedOutbound
        updated.expectedEgressIP = expectedIP
        await coordinator.saveSettings(updated, secret: apiSecret)
    }
}
