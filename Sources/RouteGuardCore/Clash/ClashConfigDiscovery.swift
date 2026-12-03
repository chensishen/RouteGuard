import Foundation

public struct DiscoveredClashConfig: Equatable, Sendable {
    public var sourceName: String
    public var accessMode: AccessMode
    public var configPath: String
    public var controllerURL: String
    public var secret: String
    public var dnsRespectRules: Bool?
    public var ruleProviderPaths: [String: String]

    public init(
        sourceName: String,
        accessMode: AccessMode = .flClashController,
        configPath: String,
        controllerURL: String,
        secret: String,
        dnsRespectRules: Bool?,
        ruleProviderPaths: [String: String] = [:]
    ) {
        self.sourceName = sourceName
        self.accessMode = accessMode
        self.configPath = configPath
        self.controllerURL = controllerURL
        self.secret = secret
        self.dnsRespectRules = dnsRespectRules
        self.ruleProviderPaths = ruleProviderPaths
    }
}

public enum ClashConfigDiscovery {
    public static func clashVergeServiceSocketPath(uid: uid_t = getuid()) -> String {
        "/var/run/clash-verge-service/users/\(uid)/verge-mihomo.sock"
    }

    private static func isExistingUnixSocket(_ path: String) -> Bool {
        var st = stat()
        guard lstat(path, &st) == 0 else { return false }
        return (st.st_mode & S_IFMT) == S_IFSOCK
    }

    private static func directoryExists(_ path: String) -> Bool {
        var isDir: ObjCBool = false
        return FileManager.default.fileExists(atPath: path, isDirectory: &isDir) && isDir.boolValue
    }

    public static func liveRuleProviderPath(
        providerName: String,
        preferredMode: AccessMode? = nil,
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
    ) -> String? {
        let trimmed = providerName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, let discovered = discover(preferredMode: preferredMode, homeDirectory: homeDirectory) else {
            return nil
        }
        return discovered.ruleProviderPaths[trimmed]
    }

    public static func discover(
        preferredMode: AccessMode? = nil,
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser,
        serviceSocketPath: String? = nil
    ) -> DiscoveredClashConfig? {
        let isRealHome = homeDirectory.standardizedFileURL == FileManager.default.homeDirectoryForCurrentUser.standardizedFileURL
        let resolvedServiceSocket = serviceSocketPath ?? (isRealHome ? clashVergeServiceSocketPath() : nil)

        let flClashCandidates: [(name: String, mode: AccessMode, url: URL)] = [
            ("FlClash", .flClashController, homeDirectory.appendingPathComponent("Library/Application Support/com.follow.clash/config.yaml"))
        ]
        let vergeDir = AppSettings.clashVergeSupportDir(homeDirectory: homeDirectory)
        let vergeCandidates: [(name: String, mode: AccessMode, url: URL)] = [
            ("Clash Verge Rev", .vergeController, vergeDir.appendingPathComponent("clash-verge.yaml")),
            ("Clash Verge", .vergeController, vergeDir.appendingPathComponent("config.yaml"))
        ]

        let orderedCandidates: [(name: String, mode: AccessMode, url: URL)]
        switch preferredMode {
        case .vergeController:
            orderedCandidates = vergeCandidates + flClashCandidates
        case .flClashController:
            orderedCandidates = flClashCandidates + vergeCandidates
        case .standaloneCore, .none:
            let runningNames = Set(CoreProcessMonitor.discoverCoreProcesses().map(\.name))
            let vergeRunning = runningNames.contains("verge-mihomo") || runningNames.contains("verge-mihomo-alpha")
            let flClashRunning = runningNames.contains("FlClashCore")
            if vergeRunning && !flClashRunning {
                orderedCandidates = vergeCandidates + flClashCandidates
            } else {
                orderedCandidates = flClashCandidates + vergeCandidates
            }
        }

        for candidate in orderedCandidates {
            guard FileManager.default.fileExists(atPath: candidate.url.path),
                  let content = try? String(contentsOf: candidate.url, encoding: .utf8),
                  var parsed = parseYAMLText(
                    content,
                    sourceName: candidate.name,
                    accessMode: candidate.mode,
                    configPath: candidate.url.path
                  ) else {
                continue
            }

            if candidate.mode == .vergeController {
                if let resolvedServiceSocket, !resolvedServiceSocket.isEmpty {
                    let parsedSocketPath = ClashAPIClient.unixSocketPath(from: parsed.controllerURL)
                    let parsedSocketExists = parsedSocketPath.map(isExistingUnixSocket) ?? false
                    if isExistingUnixSocket(resolvedServiceSocket) {
                        parsed.controllerURL = "unix://\(resolvedServiceSocket)"
                    } else if parsedSocketPath != nil && !parsedSocketExists {
                        let serviceUserDir = URL(fileURLWithPath: resolvedServiceSocket).deletingLastPathComponent().path
                        if directoryExists(serviceUserDir) {
                            parsed.controllerURL = "unix://\(resolvedServiceSocket)"
                        }
                    }
                }
                if parsed.dnsRespectRules == nil {
                    let dnsURL = vergeDir.appendingPathComponent("dns_config.yaml")
                    if let dnsContent = try? String(contentsOf: dnsURL, encoding: .utf8) {
                        parsed.dnsRespectRules = parseDNSRespectRules(from: dnsContent)
                    }
                }
            }
            return parsed
        }
        return nil
    }

    public static func candidateEndpoints(
        forMode mode: AccessMode,
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser,
        serviceSocketPath: String? = nil
    ) -> [(url: String, secret: String, sourceName: String)] {
        let isRealHome = homeDirectory.standardizedFileURL == FileManager.default.homeDirectoryForCurrentUser.standardizedFileURL
        let resolvedServiceSocket = serviceSocketPath ?? (isRealHome ? clashVergeServiceSocketPath() : nil)

        var results: [(url: String, secret: String, sourceName: String)] = []
        var seenURLs = Set<String>()

        func appendUnique(url: String, secret: String, sourceName: String) {
            let trimmed = url.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty, seenURLs.insert(trimmed).inserted else { return }
            results.append((url: trimmed, secret: secret, sourceName: sourceName))
        }

        switch mode {
        case .vergeController:
            let vergeDir = AppSettings.clashVergeSupportDir(homeDirectory: homeDirectory)
            let runtimeURL = vergeDir.appendingPathComponent("clash-verge.yaml")
            let fallbackConfigURL = vergeDir.appendingPathComponent("config.yaml")

            let runtimeParsed = (try? String(contentsOf: runtimeURL, encoding: .utf8)).flatMap {
                parseYAMLText($0, sourceName: "Clash Verge Rev", accessMode: .vergeController, configPath: runtimeURL.path)
            }
            let configParsed = (try? String(contentsOf: fallbackConfigURL, encoding: .utf8)).flatMap {
                parseYAMLText($0, sourceName: "Clash Verge", accessMode: .vergeController, configPath: fallbackConfigURL.path)
            }
            let preferredSecret = runtimeParsed?.secret ?? configParsed?.secret ?? ""

            if let resolvedServiceSocket, isExistingUnixSocket(resolvedServiceSocket) {
                appendUnique(url: "unix://\(resolvedServiceSocket)", secret: preferredSecret, sourceName: "Clash Verge Service")
            }
            if let runtimeParsed {
                appendUnique(url: runtimeParsed.controllerURL, secret: runtimeParsed.secret, sourceName: runtimeParsed.sourceName)
            }
            if let configParsed {
                appendUnique(url: configParsed.controllerURL, secret: configParsed.secret, sourceName: configParsed.sourceName)
            }
            if let resolvedServiceSocket {
                appendUnique(url: "unix://\(resolvedServiceSocket)", secret: preferredSecret, sourceName: "Clash Verge Service")
            }

        case .flClashController:
            let configURL = homeDirectory.appendingPathComponent("Library/Application Support/com.follow.clash/config.yaml")
            if let content = try? String(contentsOf: configURL, encoding: .utf8),
               let parsed = parseYAMLText(content, sourceName: "FlClash", accessMode: .flClashController, configPath: configURL.path) {
                appendUnique(url: parsed.controllerURL, secret: parsed.secret, sourceName: parsed.sourceName)
            }

        case .standaloneCore:
            break
        }

        return results
    }

    private static func parseDNSRespectRules(from yaml: String) -> Bool? {
        var inDNSBlock = false
        var dnsIndent = 0
        for rawLine in yaml.components(separatedBy: .newlines) {
            let lineWithoutCR = rawLine.replacingOccurrences(of: "\r", with: "")
            let trimmed = lineWithoutCR.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }
            let indent = lineWithoutCR.prefix { $0 == " " }.count
            if indent == 0 {
                inDNSBlock = trimmed == "dns:" || trimmed.hasPrefix("dns:")
                dnsIndent = indent
                continue
            }
            if inDNSBlock && indent <= dnsIndent {
                inDNSBlock = false
            }
            if inDNSBlock, let value = extractValue(from: trimmed, key: "respect-rules") {
                let lower = unquote(value).lowercased()
                if lower == "true" { return true }
                if lower == "false" { return false }
            }
        }
        return nil
    }

    public static func discoverAll(
        homeDirectory: URL = FileManager.default.homeDirectoryForCurrentUser
    ) -> [DiscoveredClashConfig] {
        var found: [DiscoveredClashConfig] = []
        if let fl = discover(preferredMode: .flClashController, homeDirectory: homeDirectory),
           fl.accessMode == .flClashController {
            found.append(fl)
        }
        if let verge = discover(preferredMode: .vergeController, homeDirectory: homeDirectory),
           verge.accessMode == .vergeController {
            found.append(verge)
        }
        return found
    }

    public static func parseYAMLText(
        _ yaml: String,
        sourceName: String,
        accessMode: AccessMode? = nil,
        configPath: String
    ) -> DiscoveredClashConfig? {
        var controllerRaw: String?
        var controllerUnixRaw: String?
        var secretRaw: String = ""
        var dnsRespectRules: Bool?
        var ruleProviderPaths: [String: String] = [:]
        var inDNSBlock = false
        var dnsIndent = 0
        var inRuleProvidersBlock = false
        var currentProviderName: String?
        var currentProviderIndent: Int?

        for rawLine in yaml.components(separatedBy: .newlines) {
            let lineWithoutCR = rawLine.replacingOccurrences(of: "\r", with: "")
            let trimmed = lineWithoutCR.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty || trimmed.hasPrefix("#") {
                continue
            }

            let indent = lineWithoutCR.prefix { $0 == " " }.count
            if indent == 0 {
                inDNSBlock = false
                inRuleProvidersBlock = false
                currentProviderName = nil
                currentProviderIndent = nil
            } else if inDNSBlock && indent <= dnsIndent {
                inDNSBlock = false
            }

            if indent == 0, let value = extractValue(from: trimmed, key: "external-controller") {
                let unquoted = unquote(value)
                if !unquoted.isEmpty {
                    controllerRaw = unquoted
                }
            } else if indent == 0, let value = extractValue(from: trimmed, key: "external-controller-unix") {
                let unquoted = unquote(value)
                if !unquoted.isEmpty {
                    controllerUnixRaw = unquoted
                }
            } else if indent == 0, let value = extractValue(from: trimmed, key: "secret") {
                secretRaw = unquote(value)
            } else if indent == 0 && (trimmed == "dns:" || trimmed.hasPrefix("dns:")) {
                inDNSBlock = true
                dnsIndent = indent
            } else if indent == 0 && (trimmed == "rule-providers:" || trimmed.hasPrefix("rule-providers:")) {
                inRuleProvidersBlock = true
                currentProviderName = nil
                currentProviderIndent = nil
            } else if inDNSBlock, let value = extractValue(from: trimmed, key: "respect-rules") {
                let lower = unquote(value).lowercased()
                if lower == "true" {
                    dnsRespectRules = true
                } else if lower == "false" {
                    dnsRespectRules = false
                }
            } else if inRuleProvidersBlock {
                if let pIndent = currentProviderIndent, indent <= pIndent {
                    currentProviderName = nil
                    currentProviderIndent = nil
                }
                if currentProviderName == nil {
                    if let colon = trimmed.firstIndex(of: ":") {
                        let key = String(trimmed[..<colon]).trimmingCharacters(in: .whitespaces)
                        let rest = String(trimmed[trimmed.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
                        if !key.isEmpty && (rest.isEmpty || rest.hasPrefix("#")) {
                            currentProviderName = unquote(key)
                            currentProviderIndent = indent
                        }
                    }
                } else if let providerName = currentProviderName,
                          let value = extractValue(from: trimmed, key: "path") {
                    let pathVal = unquote(value)
                    if !pathVal.isEmpty {
                        ruleProviderPaths[providerName] = pathVal
                    }
                }
            }
        }

        let normalizedURL: String
        if let controllerRaw, !controllerRaw.isEmpty {
            if controllerRaw.hasPrefix("http://") || controllerRaw.hasPrefix("https://") {
                normalizedURL = controllerRaw
            } else if controllerRaw.hasPrefix(":") {
                normalizedURL = "http://127.0.0.1\(controllerRaw)"
            } else {
                normalizedURL = "http://\(controllerRaw)"
            }
        } else if let controllerUnixRaw, controllerUnixRaw.hasPrefix("/") {
            normalizedURL = "unix://\(controllerUnixRaw)"
        } else {
            return nil
        }

        let resolvedMode: AccessMode = accessMode
            ?? (sourceName.localizedCaseInsensitiveContains("verge") ? .vergeController : .flClashController)

        return DiscoveredClashConfig(
            sourceName: sourceName,
            accessMode: resolvedMode,
            configPath: configPath,
            controllerURL: normalizedURL,
            secret: secretRaw,
            dnsRespectRules: dnsRespectRules,
            ruleProviderPaths: ruleProviderPaths
        )
    }

    private static func extractValue(from trimmedLine: String, key: String) -> String? {
        let prefix = "\(key):"
        guard trimmedLine.hasPrefix(prefix) else { return nil }
        return String(trimmedLine.dropFirst(prefix.count)).trimmingCharacters(in: .whitespaces)
    }

    private static func unquote(_ raw: String) -> String {
        var text = raw.trimmingCharacters(in: .whitespaces)
        // Strip inline comment if not quoted
        if !text.hasPrefix("\"") && !text.hasPrefix("'") {
            if let hashIdx = text.firstIndex(of: "#") {
                text = String(text[..<hashIdx]).trimmingCharacters(in: .whitespaces)
            }
        }
        if (text.hasPrefix("\"") && text.hasSuffix("\"")) || (text.hasPrefix("'") && text.hasSuffix("'")) {
            if text.count >= 2 {
                text = String(text.dropFirst().dropLast())
            }
        }
        return text
    }
}
