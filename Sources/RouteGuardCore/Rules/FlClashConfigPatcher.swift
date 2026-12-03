import Foundation

public struct FlClashTargetFiles: Equatable, Sendable {
    public var configYAMLPath: String
    public var activeProfileYAMLPath: String?

    public init(configYAMLPath: String, activeProfileYAMLPath: String?) {
        self.configYAMLPath = configYAMLPath
        self.activeProfileYAMLPath = activeProfileYAMLPath
    }
}

public struct FlClashRepairReport: Equatable, Sendable {
    public var patchedFiles: [String]
    public var backupFiles: [String]
    public var providerRuleCount: Int?
    public var effectiveRuleProviderPath: String
    public var effectiveBlockRuleProviderPath: String

    public init(
        patchedFiles: [String],
        backupFiles: [String],
        providerRuleCount: Int? = nil,
        effectiveRuleProviderPath: String = "",
        effectiveBlockRuleProviderPath: String = ""
    ) {
        self.patchedFiles = patchedFiles
        self.backupFiles = backupFiles
        self.providerRuleCount = providerRuleCount
        self.effectiveRuleProviderPath = effectiveRuleProviderPath
        self.effectiveBlockRuleProviderPath = effectiveBlockRuleProviderPath
    }
}

public enum FlClashRepairError: Error, LocalizedError, Sendable {
    case configNotFound(String)
    case missingWireGuardOutbound
    case reloadFailed(String)

    public var errorDescription: String? {
        switch self {
        case .configNotFound(let path):
            return "未找到 FlClash 配置文件: \(path)"
        case .missingWireGuardOutbound:
            return "请先在设置中选择 WireGuard 出站名称，再执行一键修复"
        case .reloadFailed(let msg):
            return "FlClash 配置已写入，但热重载内核失败（已保留 .routeguard.bak 备份）: \(msg)"
        }
    }
}

public enum FlClashConfigPatcher {
    public static func discoverActiveFlClashFiles(
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
    ) -> FlClashTargetFiles? {
        let supportDir = homeDirectory.appendingPathComponent("Library/Application Support/com.follow.clash", isDirectory: true)
        let configURL = supportDir.appendingPathComponent("config.yaml")
        guard FileManager.default.fileExists(atPath: configURL.path) else {
            return nil
        }

        var profileID: String?
        if let configText = try? String(contentsOf: configURL, encoding: .utf8) {
            // Primary: extract profile ID from `profiles/providers/<id>/rules/` in config.yaml without touching FlClash UserDefaults
            if let range = configText.range(of: #"profiles/providers/(\d+)/"#, options: .regularExpression) {
                let slice = String(configText[range])
                let parts = slice.split(separator: "/")
                if parts.count >= 3 {
                    profileID = String(parts[2])
                }
            }
        }

        if profileID == nil,
           let defaults = UserDefaults(suiteName: "com.follow.clash"),
           let flutterRaw = defaults.string(forKey: "flutter.config"),
           let data = flutterRaw.data(using: .utf8),
           let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let idNum = json["currentProfileId"] {
            profileID = "\(idNum)"
        }

        var profilePath: String?
        if let profileID {
            let candidate = supportDir.appendingPathComponent("profiles/\(profileID).yaml")
            if FileManager.default.fileExists(atPath: candidate.path) {
                profilePath = candidate.path
            }
        }

        return FlClashTargetFiles(configYAMLPath: configURL.path, activeProfileYAMLPath: profilePath)
    }

    /// Ensures the rule-provider file path stays inside FlClash's `SAFE_PATHS` (`~/Library/Application Support/com.follow.clash`).
    public static func safeRuleProviderPath(
        for settings: AppSettings,
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
    ) -> String {
        let flClashDir = AppSettings.flClashSupportDir(homeDirectory: homeDirectory).standardizedFileURL.path
        let current = ManagedApp.normalizePath(settings.ruleProviderPath)
        let prefix = flClashDir.hasSuffix("/") ? flClashDir : "\(flClashDir)/"
        if current.hasPrefix(prefix) {
            return current
        }
        return AppSettings.flClashSafeRuleProviderPath(homeDirectory: homeDirectory)
    }

    /// Ensures the block rule-provider file path stays inside FlClash's `SAFE_PATHS`.
    public static func safeBlockRuleProviderPath(
        for settings: AppSettings,
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
    ) -> String {
        let flClashDir = AppSettings.flClashSupportDir(homeDirectory: homeDirectory).standardizedFileURL.path
        let current = ManagedApp.normalizePath(settings.blockRuleProviderPath)
        let prefix = flClashDir.hasSuffix("/") ? flClashDir : "\(flClashDir)/"
        if current.hasPrefix(prefix) {
            return current
        }
        return AppSettings.flClashSafeBlockRuleProviderPath(homeDirectory: homeDirectory)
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
            throw FlClashRepairError.missingWireGuardOutbound
        }

        guard let targets = discoverActiveFlClashFiles(homeDirectory: homeDirectory) else {
            let expectedPath = homeDirectory
                .appendingPathComponent("Library/Application Support/com.follow.clash/config.yaml").path
            throw FlClashRepairError.configNotFound(expectedPath)
        }

        var effectiveSettings = settings
        effectiveSettings.ruleProviderPath = safeRuleProviderPath(for: settings, homeDirectory: homeDirectory)
        effectiveSettings.blockRuleProviderPath = safeBlockRuleProviderPath(for: settings, homeDirectory: homeDirectory)

        // 1. Ensure both rule provider files exist inside SAFE_PATHS before Clash loads them.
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

        // 2. Patch config.yaml and active local profile YAML (creating one-time .routeguard.bak backups).
        var patchedFiles: [String] = []
        var backupFiles: [String] = []
        var originalsByPath: [String: String] = [:]
        var filesToPatch = [targets.configYAMLPath]
        if let profilePath = targets.activeProfileYAMLPath {
            filesToPatch.append(profilePath)
        }

        for filePath in filesToPatch {
            let original = try String(contentsOfFile: filePath, encoding: .utf8)
            originalsByPath[filePath] = original
            let patched = patchYAML(original, settings: effectiveSettings)
            let backupPath = "\(filePath).routeguard.bak"
            if !FileManager.default.fileExists(atPath: backupPath) {
                try original.write(toFile: backupPath, atomically: true, encoding: .utf8)
                backupFiles.append(backupPath)
            }
            if patched != original {
                try RuleGenerator.writeAtomically(yaml: patched, to: filePath)
            }
            patchedFiles.append(filePath)
        }

        // 3. Hot-reload Clash core with patched config.yaml and refresh both providers.
        // If reload fails, roll back modified files immediately so no broken config remains on disk.
        do {
            try await apiClient.reloadConfig(path: targets.configYAMLPath)
            try await apiClient.refreshRuleProvider(name: effectiveSettings.ruleProviderName)
            let blockName = effectiveSettings.blockRuleProviderName.trimmingCharacters(in: .whitespacesAndNewlines)
            if !blockName.isEmpty {
                try? await apiClient.refreshRuleProvider(name: blockName)
            }
        } catch {
            for (filePath, original) in originalsByPath {
                try? RuleGenerator.writeAtomically(yaml: original, to: filePath)
            }
            throw FlClashRepairError.reloadFailed(error.localizedDescription)
        }

        let providers = try? await apiClient.getRuleProviders()
        let count = providers?[effectiveSettings.ruleProviderName]?.ruleCount
        return FlClashRepairReport(
            patchedFiles: patchedFiles,
            backupFiles: backupFiles,
            providerRuleCount: count,
            effectiveRuleProviderPath: effectiveSettings.ruleProviderPath,
            effectiveBlockRuleProviderPath: effectiveSettings.blockRuleProviderPath
        )
    }

    /// Idempotently patches a Mihomo/FlClash YAML config to declare `ruleProviderName` and
    /// `blockRuleProviderName`, prepend `RULE-SET,<blockProvider>,REJECT` followed by
    /// `RULE-SET,<provider>,<wgOutbound>`, and enable `dns.respect-rules: true`.
    public static func patchYAML(_ yaml: String, settings: AppSettings) -> String {
        let providerName = stripNewlines(settings.ruleProviderName).trimmingCharacters(in: .whitespacesAndNewlines)
        let blockProviderName = stripNewlines(settings.blockRuleProviderName).trimmingCharacters(in: .whitespacesAndNewlines)
        let outbound = stripNewlines(settings.wgOutboundName).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !providerName.isEmpty, !outbound.isEmpty else { return yaml }

        var lines = yaml
            .replacingOccurrences(of: "\r\n", with: "\n")
            .components(separatedBy: "\n")

        lines = patchRuleProvidersSection(lines: lines, providerName: providerName, providerPath: stripNewlines(settings.ruleProviderPath))
        if !blockProviderName.isEmpty {
            lines = patchRuleProvidersSection(lines: lines, providerName: blockProviderName, providerPath: stripNewlines(settings.blockRuleProviderPath))
        }
        lines = patchRulesSection(
            lines: lines,
            providerName: providerName,
            blockProviderName: blockProviderName,
            outbound: outbound,
            allowLAN: settings.allowLAN
        )
        lines = patchDNSSection(lines: lines)

        var joined = lines.joined(separator: "\n")
        if !joined.hasSuffix("\n") {
            joined += "\n"
        }
        return joined
    }

    private static func patchRuleProvidersSection(lines: [String], providerName: String, providerPath: String) -> [String] {
        var result = lines
        let escapedPath = providerPath
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        let newBlock = [
            "  \(providerName):",
            "    type: \"file\"",
            "    behavior: \"classical\"",
            "    format: \"yaml\"",
            "    path: \"\(escapedPath)\""
        ]

        if let sectionStart = findTopLevelKeyIndex(in: result, key: "rule-providers") {
            let sectionEnd = findSectionEndIndex(in: result, startIndex: sectionStart)
            // Remove existing provider block if present
            let cleanedSection = removeSubBlock(
                in: Array(result[(sectionStart + 1)..<sectionEnd]),
                subKey: providerName
            )
            result.replaceSubrange((sectionStart + 1)..<sectionEnd, with: newBlock + cleanedSection)
        } else if let rulesStart = findTopLevelKeyIndex(in: result, key: "rules") {
            result.insert(contentsOf: ["rule-providers:"] + newBlock + [""], at: rulesStart)
        } else {
            result.append(contentsOf: ["", "rule-providers:"] + newBlock)
        }
        return result
    }

    private static func patchRulesSection(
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

            // Remove any existing RULE-SET entries for either provider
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

            // Find insertion index: skip leading blank lines, comments, /32 endpoint rules, and (if allowLAN) LAN rules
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

    private static func patchDNSSection(lines: [String]) -> [String] {
        var result = lines
        if let dnsStart = findTopLevelKeyIndex(in: result, key: "dns") {
            let sectionEnd = findSectionEndIndex(in: result, startIndex: dnsStart)
            var body = Array(result[(dnsStart + 1)..<sectionEnd])

            var replacedRespectRules = false
            var hasProxyServerNameserver = false
            var emptyProxyServerNameserverIdx: Int?
            for idx in body.indices {
                let trimmed = body[idx].trimmingCharacters(in: .whitespaces)
                let indent = String(body[idx].prefix { $0 == " " })
                if indent.count <= 4 && trimmed.hasPrefix("respect-rules:") {
                    body[idx] = "\(indent)respect-rules: true"
                    replacedRespectRules = true
                }
                if indent.count <= 4 && trimmed.hasPrefix("proxy-server-nameserver:") {
                    // An empty list does not satisfy Mihomo: with `respect-rules: true` it fails validation
                    // with "proxy-server-nameserver cannot be empty".
                    if trimmed.hasSuffix("[]") {
                        emptyProxyServerNameserverIdx = idx
                    } else {
                        hasProxyServerNameserver = true
                    }
                }
            }

            if !replacedRespectRules {
                body.insert("  respect-rules: true", at: 0)
            }
            if !hasProxyServerNameserver {
                if let emptyIdx = emptyProxyServerNameserverIdx {
                    body.replaceSubrange(emptyIdx...emptyIdx, with: [
                        "  proxy-server-nameserver:",
                        "    - \"223.5.5.5\"",
                        "    - \"119.29.29.29\""
                    ])
                } else {
                    body.append(contentsOf: [
                        "  proxy-server-nameserver:",
                        "    - \"223.5.5.5\"",
                        "    - \"119.29.29.29\""
                    ])
                }
            }
            result.replaceSubrange((dnsStart + 1)..<sectionEnd, with: body)
        } else {
            result.append(contentsOf: [
                "",
                "dns:",
                "  enable: true",
                "  enhanced-mode: \"fake-ip\"",
                "  respect-rules: true",
                "  proxy-server-nameserver:",
                "    - \"223.5.5.5\"",
                "    - \"119.29.29.29\""
            ])
        }
        return result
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
                if skippingIndent == nil {
                    output.append(line)
                }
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

        // Preserve single-host /32 WireGuard endpoint bypass rules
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

    private static func singleQuoteEscaped(_ value: String) -> String {
        stripNewlines(value).replacingOccurrences(of: "'", with: "''")
    }

    private static func stripNewlines(_ value: String) -> String {
        value.replacingOccurrences(of: "\r", with: "").replacingOccurrences(of: "\n", with: "")
    }
}
