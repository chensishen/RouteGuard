import Foundation

public struct ClashVergeTargetFiles: Equatable, Sendable {
    public var supportDirPath: String
    public var runtimeConfigPath: String?
    public var globalMergePath: String
    public var globalScriptPath: String
    public var dnsConfigPath: String?

    public init(
        supportDirPath: String,
        runtimeConfigPath: String?,
        globalMergePath: String,
        globalScriptPath: String = "",
        dnsConfigPath: String?
    ) {
        self.supportDirPath = supportDirPath
        self.runtimeConfigPath = runtimeConfigPath
        self.globalMergePath = globalMergePath
        self.globalScriptPath = globalScriptPath
        self.dnsConfigPath = dnsConfigPath
    }
}

public enum ClashVergeRepairError: Error, LocalizedError, Sendable {
    case supportDirNotFound(String)
    case missingWireGuardOutbound
    case reloadFailed(String)

    public var errorDescription: String? {
        switch self {
        case .supportDirNotFound(let path):
            return "未找到 Clash Verge 配置目录: \(path)"
        case .missingWireGuardOutbound:
            return "请先在设置中选择 WireGuard / 专属线路出站名称，再执行一键修复"
        case .reloadFailed(let msg):
            return "Clash Verge 配置已写入，但热重载内核失败（已回滚并保留 .routeguard.bak 备份）: \(msg)"
        }
    }
}

public enum ClashVergeConfigPatcher {
    public static let scriptStartMarker = "// >>> RouteGuard Managed Rules Start"
    public static let scriptEndMarker = "// <<< RouteGuard Managed Rules End"

    public static func discoverActiveFiles(
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
    ) -> ClashVergeTargetFiles? {
        let fm = FileManager.default
        let supportDir = AppSettings.clashVergeSupportDir(homeDirectory: homeDirectory)
        guard fm.fileExists(atPath: supportDir.path) else {
            return nil
        }

        let runtimeURL = supportDir.appendingPathComponent("clash-verge.yaml")
        let mergeURL = supportDir.appendingPathComponent("profiles/Merge.yaml")
        let scriptURL = supportDir.appendingPathComponent("profiles/Script.js")
        let dnsURL = supportDir.appendingPathComponent("dns_config.yaml")

        return ClashVergeTargetFiles(
            supportDirPath: supportDir.path,
            runtimeConfigPath: fm.fileExists(atPath: runtimeURL.path) ? runtimeURL.path : nil,
            globalMergePath: mergeURL.path,
            globalScriptPath: scriptURL.path,
            dnsConfigPath: fm.fileExists(atPath: dnsURL.path) ? dnsURL.path : nil
        )
    }

    public static func hasInstalledClashVergeIntegration(
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
    ) -> Bool {
        guard let targets = discoverActiveFiles(homeDirectory: homeDirectory) else {
            return false
        }
        if !targets.globalScriptPath.isEmpty,
           let script = try? String(contentsOfFile: targets.globalScriptPath, encoding: .utf8),
           script.contains(scriptStartMarker) {
            return true
        }
        if let merge = try? String(contentsOfFile: targets.globalMergePath, encoding: .utf8),
           merge.contains("managed-apps") {
            return true
        }
        return false
    }

    /// Installs the persistent half of the integration into Clash Verge's global enhancement files:
    /// `profiles/Script.js` re-prepends the managed `RULE-SET` rules every time Clash Verge regenerates its
    /// runtime config (profile activation, TUN toggle, restart), which a patched `clash-verge.yaml` alone
    /// does not survive. Returns the paths that were written.
    @discardableResult
    public static func installPersistentIntegration(
        settings: AppSettings,
        managedRules: [String],
        blockRules: [String],
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
    ) throws -> [String] {
        let outbound = stripNewlines(settings.wgOutboundName).trimmingCharacters(in: .whitespacesAndNewlines)
        let providerName = stripNewlines(settings.ruleProviderName).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !outbound.isEmpty, !providerName.isEmpty,
              let targets = discoverActiveFiles(homeDirectory: homeDirectory) else {
            return []
        }

        var written: [String] = []
        if !targets.globalScriptPath.isEmpty,
           FileManager.default.fileExists(atPath: targets.globalScriptPath),
           let originalScript = try? String(contentsOfFile: targets.globalScriptPath, encoding: .utf8) {
            let backupPath = "\(targets.globalScriptPath).routeguard.bak"
            // Only pristine pre-RouteGuard content is a valid restore point.
            if !originalScript.contains(scriptStartMarker),
               !FileManager.default.fileExists(atPath: backupPath) {
                try originalScript.write(toFile: backupPath, atomically: true, encoding: .utf8)
            }
            let patchedScript = patchGlobalScriptJS(originalScript, settings: settings)
            if patchedScript != originalScript {
                try RuleGenerator.writeAtomically(yaml: patchedScript, to: targets.globalScriptPath)
                written.append(targets.globalScriptPath)
            }
        }

        if !targets.globalMergePath.isEmpty,
           FileManager.default.fileExists(atPath: targets.globalMergePath),
           let originalMerge = try? String(contentsOfFile: targets.globalMergePath, encoding: .utf8) {
            let patchedMerge = patchMergeYAML(originalMerge, settings: settings, managedRules: managedRules, blockRules: blockRules)
            if patchedMerge != originalMerge {
                try RuleGenerator.writeAtomically(yaml: patchedMerge, to: targets.globalMergePath)
                written.append(targets.globalMergePath)
            }
        }
        return written
    }

    public static func safeRuleProviderPath(
        for settings: AppSettings,
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
    ) -> String {
        let vergeDir = AppSettings.clashVergeSupportDir(homeDirectory: homeDirectory).standardizedFileURL.path
        let current = ManagedApp.normalizePath(settings.ruleProviderPath)
        let prefix = vergeDir.hasSuffix("/") ? vergeDir : "\(vergeDir)/"
        if current.hasPrefix(prefix) {
            return current
        }
        return AppSettings.clashVergeSafeRuleProviderPath(homeDirectory: homeDirectory)
    }

    public static func safeBlockRuleProviderPath(
        for settings: AppSettings,
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
    ) -> String {
        let vergeDir = AppSettings.clashVergeSupportDir(homeDirectory: homeDirectory).standardizedFileURL.path
        let current = ManagedApp.normalizePath(settings.blockRuleProviderPath)
        let prefix = vergeDir.hasSuffix("/") ? vergeDir : "\(vergeDir)/"
        if current.hasPrefix(prefix) {
            return current
        }
        return AppSettings.clashVergeSafeBlockRuleProviderPath(homeDirectory: homeDirectory)
    }

    public static func applyOneClickRepair(
        apps: [ManagedApp],
        settings: AppSettings,
        egressProbePath: String?,
        apiClient: ClashAPIClient,
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
    ) async throws -> FlClashRepairReport {
        let outbound = settings.wgOutboundName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !outbound.isEmpty else {
            throw ClashVergeRepairError.missingWireGuardOutbound
        }

        guard let targets = discoverActiveFiles(homeDirectory: homeDirectory) else {
            let expected = AppSettings.clashVergeSupportDir(homeDirectory: homeDirectory).path
            throw ClashVergeRepairError.supportDirNotFound(expected)
        }

        var effectiveSettings = settings
        effectiveSettings.ruleProviderPath = safeRuleProviderPath(for: settings, homeDirectory: homeDirectory)
        effectiveSettings.blockRuleProviderPath = safeBlockRuleProviderPath(for: settings, homeDirectory: homeDirectory)

        let managedRules = RuleGenerator.generateRuleLines(
            apps: apps,
            masterEnabled: effectiveSettings.masterEnabled,
            blockAllManaged: effectiveSettings.blockAllManaged,
            egressProbePath: egressProbePath
        )
        let blockRules = RuleGenerator.generateBlockRuleLines(
            apps: apps,
            masterEnabled: effectiveSettings.masterEnabled,
            blockAllManaged: effectiveSettings.blockAllManaged
        )

        // 1. Write reference rule-provider YAML files inside Clash Verge's support directory.
        let rulesYAML = RuleGenerator.generateYAML(
            apps: apps,
            masterEnabled: effectiveSettings.masterEnabled,
            blockAllManaged: effectiveSettings.blockAllManaged,
            egressProbePath: egressProbePath
        )
        try RuleGenerator.writeAtomically(yaml: rulesYAML, to: effectiveSettings.ruleProviderPath)

        let blockYAML = RuleGenerator.generateBlockYAML(
            apps: apps,
            masterEnabled: effectiveSettings.masterEnabled,
            blockAllManaged: effectiveSettings.blockAllManaged
        )
        try RuleGenerator.writeAtomically(yaml: blockYAML, to: effectiveSettings.blockRuleProviderPath)

        // 2. Patch global Merge.yaml (rule-providers + dns, persists across profile switches & subscription updates),
        //    global Script.js (prepends managed rules across restarts & profile switches),
        //    dns_config.yaml (if present), and live clash-verge.yaml (for immediate inline payload reload).
        var patchedFiles: [String] = []
        var backupFiles: [String] = []
        var originalsByPath: [String: String?] = [:]

        // Patch Merge.yaml
        let mergeExists = FileManager.default.fileExists(atPath: targets.globalMergePath)
        let mergeOriginal = mergeExists
            ? (try String(contentsOfFile: targets.globalMergePath, encoding: .utf8))
            : "# Profile Enhancement Merge Template for Clash Verge\n\nprofile:\n  store-selected: true\n"
        originalsByPath[targets.globalMergePath] = mergeExists ? mergeOriginal : nil
        if mergeExists {
            let backupPath = "\(targets.globalMergePath).routeguard.bak"
            if !FileManager.default.fileExists(atPath: backupPath) {
                try mergeOriginal.write(toFile: backupPath, atomically: true, encoding: .utf8)
                backupFiles.append(backupPath)
            }
        }
        let patchedMerge = patchMergeYAML(
            mergeOriginal,
            settings: effectiveSettings,
            managedRules: managedRules,
            blockRules: blockRules
        )
        if !mergeExists || patchedMerge != mergeOriginal {
            try RuleGenerator.writeAtomically(yaml: patchedMerge, to: targets.globalMergePath)
        }
        patchedFiles.append(targets.globalMergePath)

        // Patch Script.js (global script enhancement that enforces rule ordering on every Clash Verge restart/reload).
        // Clash Verge ships a default Script.js, so "file exists" must never be treated as "already patched":
        // the managed block is always (re)applied and the file rewritten when its content differs.
        if !targets.globalScriptPath.isEmpty {
            let scriptExists = FileManager.default.fileExists(atPath: targets.globalScriptPath)
            let scriptOriginal = scriptExists
                ? (try String(contentsOfFile: targets.globalScriptPath, encoding: .utf8))
                : "// Define main function (script entry)\n\nfunction main(config, profileName) {\n  return config;\n}\n"
            originalsByPath[targets.globalScriptPath] = scriptExists ? scriptOriginal : nil
            if scriptExists {
                let backupPath = "\(targets.globalScriptPath).routeguard.bak"
                // Only the pristine pre-RouteGuard content is a valid restore point; never overwrite it with
                // an already-patched script.
                if !scriptOriginal.contains(scriptStartMarker),
                   !FileManager.default.fileExists(atPath: backupPath) {
                    try scriptOriginal.write(toFile: backupPath, atomically: true, encoding: .utf8)
                    backupFiles.append(backupPath)
                }
            }
            let patchedScript = patchGlobalScriptJS(scriptOriginal, settings: effectiveSettings)
            if !scriptExists || patchedScript != scriptOriginal {
                try RuleGenerator.writeAtomically(yaml: patchedScript, to: targets.globalScriptPath)
            }
            patchedFiles.append(targets.globalScriptPath)
        }

        // Patch dns_config.yaml if present
        if let dnsPath = targets.dnsConfigPath {
            let originalDNS = try String(contentsOfFile: dnsPath, encoding: .utf8)
            originalsByPath[dnsPath] = originalDNS
            let patchedDNS = patchDNSConfigYAML(originalDNS)
            let backupPath = "\(dnsPath).routeguard.bak"
            if !FileManager.default.fileExists(atPath: backupPath) {
                try originalDNS.write(toFile: backupPath, atomically: true, encoding: .utf8)
                backupFiles.append(backupPath)
            }
            if patchedDNS != originalDNS {
                try RuleGenerator.writeAtomically(yaml: patchedDNS, to: dnsPath)
            }
            patchedFiles.append(dnsPath)
        }

        // Patch live clash-verge.yaml if present
        var latestRuntimeYAML: String?
        if let runtimePath = targets.runtimeConfigPath {
            let originalRuntime = try String(contentsOfFile: runtimePath, encoding: .utf8)
            originalsByPath[runtimePath] = originalRuntime
            let patchedRuntime = patchRuntimeYAML(
                originalRuntime,
                settings: effectiveSettings,
                managedRules: managedRules,
                blockRules: blockRules
            )
            let backupPath = "\(runtimePath).routeguard.bak"
            if !FileManager.default.fileExists(atPath: backupPath) {
                try originalRuntime.write(toFile: backupPath, atomically: true, encoding: .utf8)
                backupFiles.append(backupPath)
            }
            if patchedRuntime != originalRuntime {
                try RuleGenerator.writeAtomically(yaml: patchedRuntime, to: runtimePath)
            }
            patchedFiles.append(runtimePath)
            latestRuntimeYAML = patchedRuntime
        }

        // 3. Hot-reload running Clash Verge core via inline YAML payload (works in both Service Mode and Sidecar Mode
        //    without triggering SAFE_PATHS rejection), preserve live TUN enable state, enforce Rule mode, and verify rule placement.
        var verifiedProviders: [String: ClashRuleProviderInfo]?
        if let latestRuntimeYAML {
            do {
                let liveCfg = try? await apiClient.getConfigs()
                let payloadYAML: String
                if let liveTUN = liveCfg?.tun?.enable {
                    payloadYAML = alignRuntimeTUNEnable(latestRuntimeYAML, tunEnabled: liveTUN)
                } else {
                    payloadYAML = latestRuntimeYAML
                }
                try await apiClient.reloadConfig(payload: payloadYAML, force: false)
                try? await apiClient.patchConfig([
                    "mode": "rule",
                    "ipv6": false,
                    "find-process-mode": "always"
                ])
                let rules = try await apiClient.getRules()
                let providers = try await apiClient.getRuleProviders()
                let proxies = try await apiClient.getProxies()
                verifiedProviders = providers
                let placement = ClashAPIClient.evaluateRulePlacement(
                    rules: rules,
                    providers: providers,
                    proxies: proxies,
                    settings: effectiveSettings,
                    expectedMinRuleCount: 0
                )
                guard placement.providerExists,
                      placement.ruleExists,
                      placement.isTopPlaced,
                      placement.targetMatchesWireGuard else {
                    throw ClashVergeRepairError.reloadFailed("重载后规则未生效：\(placement.summary)")
                }
            } catch {
                for (path, original) in originalsByPath {
                    if let original {
                        try? RuleGenerator.writeAtomically(yaml: original, to: path)
                    } else {
                        try? FileManager.default.removeItem(atPath: path)
                    }
                }
                if let repairError = error as? ClashVergeRepairError {
                    throw repairError
                }
                throw ClashVergeRepairError.reloadFailed(error.localizedDescription)
            }
        }

        let providers: [String: ClashRuleProviderInfo]?
        if let verifiedProviders {
            providers = verifiedProviders
        } else {
            providers = try? await apiClient.getRuleProviders()
        }
        let count = providers?[effectiveSettings.ruleProviderName]?.ruleCount
        return FlClashRepairReport(
            patchedFiles: patchedFiles,
            backupFiles: backupFiles,
            providerRuleCount: count,
            effectiveRuleProviderPath: effectiveSettings.ruleProviderPath,
            effectiveBlockRuleProviderPath: effectiveSettings.blockRuleProviderPath
        )
    }

    /// Synchronizes RouteGuard's inline rules into Clash Verge Rev without hitting Service Mode SAFE_PATHS limits.
    /// Returns `true` when the managed rule-provider is not yet loaded in Clash Verge (caller should prompt repair).
    @discardableResult
    public static func syncRulesToClashVerge(
        apps: [ManagedApp],
        settings: AppSettings,
        egressProbePath: String?,
        apiClient: ClashAPIClient,
        blockAllOverride: Bool? = nil,
        allowMissingProviderReload: Bool = false,
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
    ) async throws -> Bool {
        let effectiveBlockAll = blockAllOverride ?? settings.blockAllManaged
        let managedRules = RuleGenerator.generateRuleLines(
            apps: apps,
            masterEnabled: settings.masterEnabled,
            blockAllManaged: effectiveBlockAll,
            egressProbePath: egressProbePath
        )
        let blockRules = RuleGenerator.generateBlockRuleLines(
            apps: apps,
            masterEnabled: settings.masterEnabled,
            blockAllManaged: effectiveBlockAll
        )

        let targets = discoverActiveFiles(homeDirectory: homeDirectory)
        let providerName = stripNewlines(settings.ruleProviderName).trimmingCharacters(in: .whitespacesAndNewlines)
        let blockProviderName = stripNewlines(settings.blockRuleProviderName).trimmingCharacters(in: .whitespacesAndNewlines)
        let outbound = stripNewlines(settings.wgOutboundName).trimmingCharacters(in: .whitespacesAndNewlines)

        // Keep Merge.yaml inline rule-providers synchronized if already patched into Clash Verge.
        if let mergePath = targets?.globalMergePath,
           FileManager.default.fileExists(atPath: mergePath),
           !outbound.isEmpty,
           !providerName.isEmpty,
           let originalMerge = try? String(contentsOfFile: mergePath, encoding: .utf8),
           originalMerge.contains(providerName) {
            let updatedMerge = patchMergeYAML(
                originalMerge,
                settings: settings,
                managedRules: managedRules,
                blockRules: blockRules
            )
            if updatedMerge != originalMerge {
                try? RuleGenerator.writeAtomically(yaml: updatedMerge, to: mergePath)
            }
        }

        // Keep global Script.js synchronized once integration is installed, so a changed outbound or provider
        // name cannot leave a stale script that re-injects the wrong rule on the next Clash Verge regeneration.
        if let scriptPath = targets?.globalScriptPath,
           !scriptPath.isEmpty,
           FileManager.default.fileExists(atPath: scriptPath),
           !outbound.isEmpty,
           !providerName.isEmpty,
           let originalScript = try? String(contentsOfFile: scriptPath, encoding: .utf8),
           originalScript.contains(scriptStartMarker) {
            let updatedScript = patchGlobalScriptJS(originalScript, settings: settings)
            if updatedScript != originalScript {
                try? RuleGenerator.writeAtomically(yaml: updatedScript, to: scriptPath)
            }
        }

        // `allowMissingProviderReload` marks a self-heal: Clash Verge dropped the managed rules, which means the
        // runtime file alone is not surviving its regeneration. Install the persistent script so this is the
        // last time. A failure here must not block the immediate repair below.
        if allowMissingProviderReload, !hasInstalledClashVergeIntegration(homeDirectory: homeDirectory) {
            try? installPersistentIntegration(
                settings: settings,
                managedRules: managedRules,
                blockRules: blockRules,
                homeDirectory: homeDirectory
            )
        }

        let providers = try await apiClient.getRuleProviders()
        let providerPresent = !providerName.isEmpty && providers[providerName] != nil
        guard providerPresent || allowMissingProviderReload else {
            return true
        }

        if let runtimePath = targets?.runtimeConfigPath,
           !outbound.isEmpty,
           let originalRuntime = try? String(contentsOfFile: runtimePath, encoding: .utf8) {
            let patchedRuntime = patchRuntimeYAML(
                originalRuntime,
                settings: settings,
                managedRules: managedRules,
                blockRules: blockRules
            )
            if patchedRuntime != originalRuntime {
                try? RuleGenerator.writeAtomically(yaml: patchedRuntime, to: runtimePath)
            }
            let liveCfg = try? await apiClient.getConfigs()
            let payloadYAML: String
            if let liveTUN = liveCfg?.tun?.enable {
                payloadYAML = alignRuntimeTUNEnable(patchedRuntime, tunEnabled: liveTUN)
            } else {
                payloadYAML = patchedRuntime
            }
            try await apiClient.reloadConfig(payload: payloadYAML, force: false)
            return false
        }

        guard providerPresent else {
            return true
        }

        // Fallback if runtime config file isn't present
        try await apiClient.refreshRuleProvider(name: providerName)
        if !blockProviderName.isEmpty, providers[blockProviderName] != nil {
            try? await apiClient.refreshRuleProvider(name: blockProviderName)
        }
        return false
    }

    /// Idempotently patches Clash Verge's live `clash-verge.yaml`:
    /// adds inline rule-providers, prepends managed rules, enables `dns.respect-rules: true` & `dns.ipv6: false`,
    /// and enforces `mode: rule`, `find-process-mode: always`, and `ipv6: false`.
    public static func patchRuntimeYAML(
        _ yaml: String,
        settings: AppSettings,
        managedRules: [String] = [],
        blockRules: [String] = []
    ) -> String {
        let providerName = stripNewlines(settings.ruleProviderName).trimmingCharacters(in: .whitespacesAndNewlines)
        let blockProviderName = stripNewlines(settings.blockRuleProviderName).trimmingCharacters(in: .whitespacesAndNewlines)
        let outbound = stripNewlines(settings.wgOutboundName).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !providerName.isEmpty, !outbound.isEmpty else { return yaml }

        var lines = yaml
            .replacingOccurrences(of: "\r\n", with: "\n")
            .components(separatedBy: "\n")

        lines = upsertTopLevelScalar(lines: lines, key: "mode", value: "rule")
        lines = upsertTopLevelScalar(lines: lines, key: "ipv6", value: "false")
        lines = upsertTopLevelScalar(lines: lines, key: "find-process-mode", value: "always")
        lines = patchDNSSection(lines: lines)
        // Drop the `prepend-rules` block an earlier RouteGuard build used to insert: Clash Verge does not
        // treat it as a merge key, so it is never applied and only drifts the runtime file from Verge's own.
        lines = stripManagedPrependRulesSection(
            lines: lines,
            providerName: providerName,
            blockProviderName: blockProviderName
        )
        lines = patchInlineRuleProviderSection(
            lines: lines,
            providerName: providerName,
            payloadRules: managedRules,
            insertBeforeRulesKey: true
        )
        if !blockProviderName.isEmpty {
            lines = patchInlineRuleProviderSection(
                lines: lines,
                providerName: blockProviderName,
                payloadRules: blockRules,
                insertBeforeRulesKey: true
            )
        }
        lines = patchRuntimeRulesSection(
            lines: lines,
            providerName: providerName,
            blockProviderName: blockProviderName,
            outbound: outbound,
            allowLAN: settings.allowLAN
        )

        var patched = lines.joined(separator: "\n")
        if !patched.hasSuffix("\n") {
            patched += "\n"
        }
        return patched
    }

    /// Idempotently patches Clash Verge's global enhancement `profiles/Merge.yaml` using `type: inline`.
    /// Note: Clash Verge Rev 2.5.8 ignores `prepend-rules:` in `Merge.yaml`; managed rules are prepended via `profiles/Script.js`.
    public static func patchMergeYAML(
        _ yaml: String,
        settings: AppSettings,
        managedRules: [String] = [],
        blockRules: [String] = []
    ) -> String {
        let providerName = stripNewlines(settings.ruleProviderName).trimmingCharacters(in: .whitespacesAndNewlines)
        let blockProviderName = stripNewlines(settings.blockRuleProviderName).trimmingCharacters(in: .whitespacesAndNewlines)
        let outbound = stripNewlines(settings.wgOutboundName).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !providerName.isEmpty, !outbound.isEmpty else { return yaml }

        var lines = yaml
            .replacingOccurrences(of: "\r\n", with: "\n")
            .components(separatedBy: "\n")

        lines = upsertTopLevelScalar(lines: lines, key: "ipv6", value: "false")
        lines = upsertTopLevelScalar(lines: lines, key: "find-process-mode", value: "always")
        lines = patchDNSSection(lines: lines)
        lines = patchInlineRuleProviderSection(
            lines: lines,
            providerName: providerName,
            payloadRules: managedRules,
            insertBeforeRulesKey: false
        )
        if !blockProviderName.isEmpty {
            lines = patchInlineRuleProviderSection(
                lines: lines,
                providerName: blockProviderName,
                payloadRules: blockRules,
                insertBeforeRulesKey: false
            )
        }
        lines = stripManagedPrependRulesSection(
            lines: lines,
            providerName: providerName,
            blockProviderName: blockProviderName
        )

        var joined = lines.joined(separator: "\n")
        if !joined.hasSuffix("\n") {
            joined += "\n"
        }
        return joined
    }

    /// Idempotently patches Clash Verge Rev's global `profiles/Script.js` so managed `RULE-SET` rules
    /// are prepended deterministically on every profile switch, subscription refresh, or Clash Verge restart.
    public static func patchGlobalScriptJS(_ script: String, settings: AppSettings) -> String {
        let providerName = jsDoubleQuotedSafe(stripNewlines(settings.ruleProviderName).trimmingCharacters(in: .whitespacesAndNewlines))
        let blockProviderName = jsDoubleQuotedSafe(stripNewlines(settings.blockRuleProviderName).trimmingCharacters(in: .whitespacesAndNewlines))
        let outbound = jsDoubleQuotedSafe(stripNewlines(settings.wgOutboundName).trimmingCharacters(in: .whitespacesAndNewlines))
        guard !providerName.isEmpty, !outbound.isEmpty else { return script }

        let blockRuleJS = blockProviderName.isEmpty ? "" : "RULE-SET,\(blockProviderName),REJECT"
        let managedRuleJS = "RULE-SET,\(providerName),\(outbound)"
        let allowLANJS = settings.allowLAN ? "true" : "false"

        let managedBlock = """
        \(scriptStartMarker)
        function main(config, profileName) {
          var c = (typeof __rgUserMain === "function" ? __rgUserMain(config, profileName) : config) || config || {};
          c["mode"] = "rule";
          c["ipv6"] = false;
          c["find-process-mode"] = "always";

          var blockProvider = "\(blockProviderName)";
          var managedProvider = "\(providerName)";
          var blockRule = "\(blockRuleJS)";
          var managedRule = "\(managedRuleJS)";
          var allowLAN = \(allowLANJS);

          var rules = Array.isArray(c["rules"]) ? c["rules"] : [];
          var leading = [];
          var rest = [];

          for (var i = 0; i < rules.length; i++) {
            var item = String(rules[i]);
            var parts = item.split(",");
            var rType = parts.length > 0 ? parts[0].replace(/^\\s+|\\s+$/g, "").toUpperCase() : "";
            var payload = parts.length > 1 ? parts[1].replace(/^\\s+|\\s+$/g, "") : "";
            var payloadLower = payload.toLowerCase();

            if (rType === "RULE-SET" && (payload === managedProvider || (blockProvider !== "" && payload === blockProvider))) {
              continue;
            }
            var isHostCIDR = (rType === "IP-CIDR" || rType === "IP-CIDR6") && payloadLower.slice(-3) === "/32";
            var isLANRule = allowLAN && (
              (rType === "RULE-SET" && (payloadLower === "private" || payloadLower === "lancidr" || payloadLower === "lan")) ||
              (rType === "GEOIP" && payloadLower === "lan")
            );
            if (rest.length === 0 && (isHostCIDR || isLANRule)) {
              leading.push(item);
            } else {
              rest.push(item);
            }
          }

          var inserted = [];
          if (blockRule !== "") {
            inserted.push(blockRule);
          }
          inserted.push(managedRule);

          c["rules"] = leading.concat(inserted, rest);
          return c;
        }
        \(scriptEndMarker)
        """

        let normalized = script.replacingOccurrences(of: "\r\n", with: "\n")
        if let startRange = normalized.range(of: scriptStartMarker),
           let endRange = normalized.range(of: scriptEndMarker),
           startRange.lowerBound <= endRange.lowerBound {
            var updated = normalized
            updated.replaceSubrange(startRange.lowerBound..<endRange.upperBound, with: managedBlock)
            if !updated.hasSuffix("\n") {
                updated += "\n"
            }
            return updated
        }

        // Preserve any user-defined `main` function under `__rgUserMain` so calling it from our `main`
        // does not trigger infinite hoisting recursion.
        var body = normalized
        if let fnRegex = try? NSRegularExpression(pattern: #"(?m)\bfunction\s+main\s*\("#) {
            body = fnRegex.stringByReplacingMatches(
                in: body,
                range: NSRange(location: 0, length: body.utf16.count),
                withTemplate: "function __rgUserMain("
            )
        }
        if let varRegex = try? NSRegularExpression(pattern: #"(?m)\b(const|let|var)\s+main\s*="#) {
            body = varRegex.stringByReplacingMatches(
                in: body,
                range: NSRange(location: 0, length: body.utf16.count),
                withTemplate: "$1 __rgUserMain ="
            )
        }

        let trimmedBody = body.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmedBody.isEmpty {
            return managedBlock + "\n"
        }
        return trimmedBody + "\n\n" + managedBlock + "\n"
    }

    /// Aligns the top-level `tun.enable` value in a runtime `clash-verge.yaml` string with the live
    /// Clash Verge core state so hot-reloading inline rules does not accidentally toggle TUN off or on.
    public static func alignRuntimeTUNEnable(_ yaml: String, tunEnabled: Bool) -> String {
        var lines = yaml
            .replacingOccurrences(of: "\r\n", with: "\n")
            .components(separatedBy: "\n")
        guard let tunStart = findTopLevelKeyIndex(in: lines, key: "tun") else {
            return yaml
        }
        let sectionEnd = findSectionEndIndex(in: lines, startIndex: tunStart)
        let targetValue = tunEnabled ? "true" : "false"
        var replaced = false
        for idx in (tunStart + 1)..<sectionEnd {
            let trimmed = lines[idx].trimmingCharacters(in: .whitespaces)
            let indent = String(lines[idx].prefix { $0 == " " })
            if indent.count <= 4 && (trimmed == "enable:" || trimmed.hasPrefix("enable:")) {
                lines[idx] = "\(indent)enable: \(targetValue)"
                replaced = true
                break
            }
        }
        if !replaced {
            lines.insert("  enable: \(targetValue)", at: tunStart + 1)
        }
        var joined = lines.joined(separator: "\n")
        if !joined.hasSuffix("\n") {
            joined += "\n"
        }
        return joined
    }

    /// Ensures `dns.respect-rules: true` and `dns.ipv6: false` inside Clash Verge's `dns_config.yaml`.
    public static func patchDNSConfigYAML(_ yaml: String) -> String {
        var lines = yaml
            .replacingOccurrences(of: "\r\n", with: "\n")
            .components(separatedBy: "\n")
        lines = patchDNSSection(lines: lines)
        var joined = lines.joined(separator: "\n")
        if !joined.hasSuffix("\n") {
            joined += "\n"
        }
        return joined
    }

    // MARK: - YAML Line Helpers

    private static func upsertTopLevelScalar(lines: [String], key: String, value: String) -> [String] {
        var result = lines
        if let idx = findTopLevelKeyIndex(in: result, key: key) {
            result[idx] = "\(key): \(value)"
            return result
        }
        // Insert after leading comments/blank lines
        var insertIdx = 0
        while insertIdx < result.count {
            let trimmed = result[insertIdx].trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty || trimmed.hasPrefix("#") {
                insertIdx += 1
            } else {
                break
            }
        }
        result.insert("\(key): \(value)", at: insertIdx)
        return result
    }

    private static func patchDNSSection(lines: [String]) -> [String] {
        var result = lines
        if let dnsStart = findTopLevelKeyIndex(in: result, key: "dns") {
            let sectionEnd = findSectionEndIndex(in: result, startIndex: dnsStart)
            var body = Array(result[(dnsStart + 1)..<sectionEnd])
            var replacedRespectRules = false
            var replacedIPv6 = false
            var hasNonEmptyProxyServerNameserver = false
            var emptyProxyServerNameserverIdx: Int?
            for idx in body.indices {
                let trimmed = body[idx].trimmingCharacters(in: .whitespaces)
                let indent = String(body[idx].prefix { $0 == " " })
                if indent.count <= 4 && (trimmed == "respect-rules:" || trimmed.hasPrefix("respect-rules:")) {
                    body[idx] = "\(indent)respect-rules: true"
                    replacedRespectRules = true
                }
                if indent.count <= 4 && (trimmed == "ipv6:" || trimmed.hasPrefix("ipv6:")) {
                    body[idx] = "\(indent)ipv6: false"
                    replacedIPv6 = true
                }
                if indent.count <= 4 && (trimmed == "proxy-server-nameserver:" || trimmed.hasPrefix("proxy-server-nameserver:")) {
                    if trimmed.hasSuffix("[]") {
                        emptyProxyServerNameserverIdx = idx
                    } else {
                        hasNonEmptyProxyServerNameserver = true
                    }
                }
            }
            if !hasNonEmptyProxyServerNameserver {
                if let emptyIdx = emptyProxyServerNameserverIdx {
                    let indent = String(body[emptyIdx].prefix { $0 == " " })
                    body.replaceSubrange(emptyIdx...emptyIdx, with: [
                        "\(indent)proxy-server-nameserver:",
                        "\(indent)  - \"223.5.5.5\"",
                        "\(indent)  - \"119.29.29.29\""
                    ])
                } else {
                    body.append(contentsOf: [
                        "  proxy-server-nameserver:",
                        "    - \"223.5.5.5\"",
                        "    - \"119.29.29.29\""
                    ])
                }
            }
            if !replacedIPv6 {
                body.insert("  ipv6: false", at: 0)
            }
            if !replacedRespectRules {
                body.insert("  respect-rules: true", at: 0)
            }
            result.replaceSubrange((dnsStart + 1)..<sectionEnd, with: body)
        } else {
            result.append(contentsOf: [
                "",
                "dns:",
                "  enable: true",
                "  ipv6: false",
                "  enhanced-mode: fake-ip",
                "  respect-rules: true",
                "  proxy-server-nameserver:",
                "    - \"223.5.5.5\"",
                "    - \"119.29.29.29\""
            ])
        }
        return result
    }

    private static func patchInlineRuleProviderSection(
        lines: [String],
        providerName: String,
        payloadRules: [String],
        insertBeforeRulesKey: Bool
    ) -> [String] {
        var result = lines
        var newBlock = [
            "  \(providerName):",
            "    type: \"inline\"",
            "    behavior: \"classical\""
        ]
        if payloadRules.isEmpty {
            newBlock.append("    payload: []")
        } else {
            newBlock.append("    payload:")
            for rule in payloadRules {
                newBlock.append("      - '\(singleQuoteEscaped(rule))'")
            }
        }

        if let sectionStart = findTopLevelKeyIndex(in: result, key: "rule-providers") {
            let sectionEnd = findSectionEndIndex(in: result, startIndex: sectionStart)
            let cleanedSection = removeSubBlock(
                in: Array(result[(sectionStart + 1)..<sectionEnd]),
                subKey: providerName
            )
            result.replaceSubrange((sectionStart + 1)..<sectionEnd, with: newBlock + cleanedSection)
        } else if insertBeforeRulesKey, let rulesStart = findTopLevelKeyIndex(in: result, key: "rules") {
            result.insert(contentsOf: ["rule-providers:"] + newBlock + [""], at: rulesStart)
        } else {
            result.append(contentsOf: ["", "rule-providers:"] + newBlock)
        }
        return result
    }

    private static func patchRuntimeRulesSection(
        lines: [String],
        providerName: String,
        blockProviderName: String,
        outbound: String,
        allowLAN: Bool
    ) -> [String] {
        var result = lines

        if let rulesStart = findTopLevelKeyIndex(in: result, key: "rules") {
            let sectionEnd = findSectionEndIndex(in: result, startIndex: rulesStart)
            var body = Array(result[(rulesStart + 1)..<sectionEnd])
            body.removeAll { line in
                isManagedRuleSetLine(line, providerName: providerName)
                    || (!blockProviderName.isEmpty && isManagedRuleSetLine(line, providerName: blockProviderName))
            }

            let listIndent = body.first(where: { $0.trimmingCharacters(in: .whitespaces).hasPrefix("-") })
                .map { String($0.prefix { $0 == " " }) } ?? "  "

            var rulesToInsert: [String] = []
            if !blockProviderName.isEmpty {
                rulesToInsert.append("\(listIndent)- 'RULE-SET,\(singleQuoteEscaped(blockProviderName)),REJECT'")
            }
            rulesToInsert.append("\(listIndent)- 'RULE-SET,\(singleQuoteEscaped(providerName)),\(singleQuoteEscaped(outbound))'")

            var insertOffset = 0
            while insertOffset < body.count {
                let trimmed = body[insertOffset].trimmingCharacters(in: .whitespaces)
                if trimmed.isEmpty || trimmed.hasPrefix("#") || isAllowedLeadingRuleLine(trimmed, allowLAN: allowLAN) {
                    insertOffset += 1
                } else {
                    break
                }
            }
            body.insert(contentsOf: rulesToInsert, at: insertOffset)
            result.replaceSubrange((rulesStart + 1)..<sectionEnd, with: body)
        } else {
            var rulesToInsert: [String] = []
            if !blockProviderName.isEmpty {
                rulesToInsert.append("  - 'RULE-SET,\(singleQuoteEscaped(blockProviderName)),REJECT'")
            }
            rulesToInsert.append("  - 'RULE-SET,\(singleQuoteEscaped(providerName)),\(singleQuoteEscaped(outbound))'")
            result.append(contentsOf: ["", "rules:"] + rulesToInsert)
        }
        return result
    }

    private static func isAllowedLeadingRuleLine(_ trimmedLine: String, allowLAN: Bool) -> Bool {
        guard trimmedLine.hasPrefix("-") else { return false }
        var body = String(trimmedLine.dropFirst()).trimmingCharacters(in: .whitespaces)
        if (body.hasPrefix("'") && body.hasSuffix("'")) || (body.hasPrefix("\"") && body.hasSuffix("\"")) {
            if body.count >= 2 {
                body = String(body.dropFirst().dropLast())
            }
        }
        let parts = body.split(separator: ",", omittingEmptySubsequences: false).map {
            $0.trimmingCharacters(in: .whitespaces)
        }
        guard parts.count >= 2 else { return false }
        let ruleType = parts[0].uppercased()
        let payload = parts[1].lowercased()

        if (ruleType == "IP-CIDR" || ruleType == "IP-CIDR6") && payload.hasSuffix("/32") {
            return true
        }
        if allowLAN {
            if ruleType == "RULE-SET" && (payload == "private" || payload == "lancidr" || payload == "lan") {
                return true
            }
            if ruleType == "GEOIP" && payload == "lan" {
                return true
            }
        }
        return false
    }

    private static func stripManagedPrependRulesSection(
        lines: [String],
        providerName: String,
        blockProviderName: String
    ) -> [String] {
        guard let start = findTopLevelKeyIndex(in: lines, key: "prepend-rules") else {
            return lines
        }
        var result = lines
        let sectionEnd = findSectionEndIndex(in: result, startIndex: start)
        var body = Array(result[(start + 1)..<sectionEnd])
        body.removeAll { line in
            isManagedRuleSetLine(line, providerName: providerName)
                || (!blockProviderName.isEmpty && isManagedRuleSetLine(line, providerName: blockProviderName))
                || isRouteGuardLANLine(line)
        }
        let hasRemainingItems = body.contains { !$0.trimmingCharacters(in: .whitespaces).isEmpty }
        if hasRemainingItems {
            result.replaceSubrange((start + 1)..<sectionEnd, with: body)
        } else {
            result.removeSubrange(start..<sectionEnd)
            while result.last?.trimmingCharacters(in: .whitespaces).isEmpty == true {
                result.removeLast()
            }
        }
        return result
    }

    private static func jsDoubleQuotedSafe(_ value: String) -> String {
        stripNewlines(value)
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
    }

    private static func findTopLevelKeyIndex(in lines: [String], key: String) -> Int? {
        lines.firstIndex { line in
            guard !line.isEmpty, let first = line.first, !first.isWhitespace, first != "#", first != "-" else {
                return false
            }
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            return trimmed == "\(key):" || trimmed.hasPrefix("\(key): ") || trimmed.hasPrefix("\(key):#")
        }
    }

    private static func findSectionEndIndex(in lines: [String], startIndex: Int) -> Int {
        var idx = startIndex + 1
        while idx < lines.count {
            let line = lines[idx]
            if let first = line.first, !first.isWhitespace, first != "#", first != "-" {
                break
            }
            idx += 1
        }
        return idx
    }

    private static func removeSubBlock(in sectionLines: [String], subKey: String) -> [String] {
        var output: [String] = []
        var skippingIndent: Int?
        for line in sectionLines {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty {
                skippingIndent = nil
                output.append(line)
                continue
            }
            if trimmed.hasPrefix("#") {
                if skippingIndent == nil { output.append(line) }
                continue
            }
            let indent = line.prefix { $0 == " " }.count
            if let targetIndent = skippingIndent {
                if indent > targetIndent {
                    continue
                } else {
                    skippingIndent = nil
                }
            }
            if trimmed == "\(subKey):" || trimmed.hasPrefix("\(subKey): ") {
                skippingIndent = indent
                continue
            }
            output.append(line)
        }
        return output
    }

    private static func isManagedRuleSetLine(_ line: String, providerName: String) -> Bool {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        guard trimmed.hasPrefix("-") else { return false }
        var body = String(trimmed.dropFirst()).trimmingCharacters(in: .whitespaces)
        if (body.hasPrefix("'") && body.hasSuffix("'")) || (body.hasPrefix("\"") && body.hasSuffix("\"")) {
            if body.count >= 2 {
                body = String(body.dropFirst().dropLast())
            }
        }
        let parts = body.split(separator: ",", omittingEmptySubsequences: false).map {
            $0.trimmingCharacters(in: .whitespaces)
        }
        guard parts.count >= 2 else { return false }
        return parts[0].uppercased() == "RULE-SET" && parts[1] == providerName
    }

    private static func isRouteGuardLANLine(_ line: String) -> Bool {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        return trimmed == "- 'GEOIP,LAN,DIRECT,no-resolve'" || trimmed == "- \"GEOIP,LAN,DIRECT,no-resolve\""
    }

    private static func singleQuoteEscaped(_ value: String) -> String {
        stripNewlines(value).replacingOccurrences(of: "'", with: "''")
    }

    private static func stripNewlines(_ value: String) -> String {
        value.replacingOccurrences(of: "\r", with: "").replacingOccurrences(of: "\n", with: "")
    }
}
