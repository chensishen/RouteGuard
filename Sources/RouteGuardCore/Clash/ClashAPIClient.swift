import Darwin
import Foundation

public enum ClashAPIError: Error, LocalizedError, Sendable, Equatable {
    case invalidURL(String)
    case nonLoopbackHost(String)
    case httpStatus(Int, String)
    case emptyResponse
    case unixSocketError(String)

    public var errorDescription: String? {
        switch self {
        case .invalidURL(let raw):
            return "无效的控制接口地址: \(raw)"
        case .nonLoopbackHost(let host):
            return "出于安全限制，Clash 控制接口仅允许连接本机地址 (127.0.0.1 / localhost / ::1 / unix://)，当前地址为: \(host)"
        case .httpStatus(let code, let body):
            return "Clash API 返回 HTTP \(code): \(body)"
        case .emptyResponse:
            return "Clash API 返回空响应"
        case .unixSocketError(let detail):
            return "无法通过本地 Unix Socket 连接 Clash API: \(detail)"
        }
    }
}

public struct RulePlacementEvaluation: Equatable, Sendable {
    public var providerExists: Bool
    public var providerBehaviorValid: Bool
    public var providerRuleCount: Int
    public var providerHasExpectedRules: Bool
    public var ruleExists: Bool
    public var ruleIndex: Int?
    public var isTopPlaced: Bool
    public var targetMatchesWireGuard: Bool
    public var outboundIsDirectLeaf: Bool
    public var outboundType: String
    public var blockingRulesBefore: [String]
    public var summary: String

    public var isFullyValid: Bool {
        providerExists && providerBehaviorValid && providerHasExpectedRules && ruleExists && isTopPlaced && targetMatchesWireGuard && outboundIsDirectLeaf
    }
}

public actor ClashAPIClient {
    private let session: URLSession
    private var baseURLString: String
    private var secret: String
    private let decoder = JSONDecoder()

    public init(
        baseURLString: String = "http://127.0.0.1:9090",
        secret: String = "",
        session: URLSession? = nil
    ) {
        self.baseURLString = baseURLString
        self.secret = secret
        if let session {
            self.session = session
        } else {
            let cfg = URLSessionConfiguration.ephemeral
            cfg.connectionProxyDictionary = [:]
            cfg.timeoutIntervalForRequest = 4
            cfg.timeoutIntervalForResource = 8
            self.session = URLSession(configuration: cfg)
        }
    }

    /// A delay test blocks until the remote answers or Mihomo's own `timeout` elapses, so this request needs a
    /// longer budget than the 4s default; otherwise a slow-but-alive line is reported as a client timeout.
    public func testProxyDelay(
        name: String,
        testURL: String = "https://www.gstatic.com/generate_204",
        timeoutMs: Int = 4000
    ) async throws -> Int? {
        let encoded = Self.encodePathSegment(name)
        var req = try makeRequest(
            path: "/proxies/\(encoded)/delay",
            method: "GET",
            queryItems: [
                URLQueryItem(name: "url", value: testURL),
                URLQueryItem(name: "timeout", value: String(timeoutMs))
            ]
        )
        req.timeoutInterval = Double(timeoutMs) / 1000.0 + 3
        let data = try await send(req)
        let decoded = try decoder.decode(ClashDelayResponse.self, from: data)
        return decoded.delay
    }

    private static let urlPathSegmentAllowed: CharacterSet = CharacterSet.urlPathAllowed
        .subtracting(CharacterSet(charactersIn: "/?#"))

    public static func encodePathSegment(_ value: String) -> String {
        value.addingPercentEncoding(withAllowedCharacters: urlPathSegmentAllowed) ?? value
    }

    public func updateCredentials(baseURLString: String, secret: String) {
        self.baseURLString = baseURLString
        self.secret = secret
    }

    public static func unixSocketPath(from raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.lowercased().hasPrefix("unix://") else { return nil }
        let path = String(trimmed.dropFirst("unix://".count))
        guard path.hasPrefix("/"),
              !path.contains("\r"),
              !path.contains("\n"),
              !path.contains("\0"),
              !path.split(separator: "/").contains("..") else {
            return nil
        }
        return path
    }

    public static func validateLoopbackURL(_ raw: String) throws -> URL {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.lowercased().hasPrefix("unix://") {
            guard let socketPath = unixSocketPath(from: trimmed) else {
                throw ClashAPIError.invalidURL(raw)
            }
            let addr = sockaddr_un()
            let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
            guard socketPath.utf8CString.count <= maxLen else {
                throw ClashAPIError.invalidURL(raw)
            }
            let encoded = socketPath.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? socketPath
            guard let url = URL(string: "unix://\(encoded)") else {
                throw ClashAPIError.invalidURL(raw)
            }
            return url
        }

        let normalized = trimmed.contains("://") ? trimmed : "http://\(trimmed)"
        guard let url = URL(string: normalized),
              let scheme = url.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = url.host?.lowercased() else {
            throw ClashAPIError.invalidURL(raw)
        }

        let allowedHosts: Set<String> = ["127.0.0.1", "localhost", "::1", "[::1]"]
        guard allowedHosts.contains(host) else {
            throw ClashAPIError.nonLoopbackHost(host)
        }
        return url
    }

    private func makeRequest(path: String, method: String = "GET", queryItems: [URLQueryItem]? = nil) throws -> URLRequest {
        let baseURL = try Self.validateLoopbackURL(baseURLString)
        if baseURL.scheme?.lowercased() == "unix" {
            var components = URLComponents()
            components.scheme = "http"
            components.host = "localhost"
            components.path = path.hasPrefix("/") ? path : "/\(path)"
            if let queryItems, !queryItems.isEmpty {
                components.queryItems = queryItems
            }
            guard let syntheticURL = components.url else {
                throw ClashAPIError.invalidURL(baseURLString + path)
            }
            var req = URLRequest(url: syntheticURL)
            req.httpMethod = method
            req.setValue("application/json", forHTTPHeaderField: "Accept")
            if !secret.isEmpty {
                req.setValue("Bearer \(secret)", forHTTPHeaderField: "Authorization")
            }
            return req
        }

        guard var components = URLComponents(url: baseURL, resolvingAgainstBaseURL: false) else {
            throw ClashAPIError.invalidURL(baseURLString)
        }
        let cleanBasePath = components.path.hasSuffix("/") ? String(components.path.dropLast()) : components.path
        let cleanSubPath = path.hasPrefix("/") ? path : "/\(path)"
        components.path = cleanBasePath + cleanSubPath
        if let queryItems, !queryItems.isEmpty {
            components.queryItems = queryItems
        }
        guard let finalURL = components.url else {
            throw ClashAPIError.invalidURL(baseURLString + path)
        }

        var req = URLRequest(url: finalURL)
        req.httpMethod = method
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        if !secret.isEmpty {
            req.setValue("Bearer \(secret)", forHTTPHeaderField: "Authorization")
        }
        return req
    }

    private func send(_ request: URLRequest) async throws -> Data {
        // Unix-socket requests bypass URLSession, so honour the per-request timeout explicitly.
        let timeout = request.timeoutInterval
        if let socketPath = Self.unixSocketPath(from: baseURLString) {
            return try await sendOverUnixSocket(request, socketPath: socketPath, timeout: timeout)
        }
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw ClashAPIError.emptyResponse
        }
        guard (200...299).contains(http.statusCode) else {
            let body = String(data: data, encoding: .utf8) ?? ""
            throw ClashAPIError.httpStatus(http.statusCode, body)
        }
        return data
    }

    private func sendOverUnixSocket(_ request: URLRequest, socketPath: String, timeout: TimeInterval) async throws -> Data {
        let method = request.httpMethod ?? "GET"
        let requestTarget: String = {
            guard let url = request.url, let comps = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
                return "/"
            }
            let p = comps.percentEncodedPath.isEmpty ? "/" : comps.percentEncodedPath
            if let q = comps.percentEncodedQuery, !q.isEmpty {
                return "\(p)?\(q)"
            }
            return p
        }()
        let headers = request.allHTTPHeaderFields ?? [:]
        let body = request.httpBody ?? Data()

        return try await Task.detached(priority: .userInitiated) {
            try Self.performUnixHTTPRequest(
                socketPath: socketPath,
                method: method,
                requestTarget: requestTarget,
                headers: headers,
                body: body,
                timeout: timeout
            )
        }.value
    }

    private static func performUnixHTTPRequest(
        socketPath: String,
        method: String,
        requestTarget: String,
        headers: [String: String],
        body: Data,
        timeout: TimeInterval = 4
    ) throws -> Data {
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw ClashAPIError.unixSocketError("socket() errno \(errno)")
        }
        defer { Darwin.close(fd) }

        let wholeSeconds = Int(timeout)
        let microseconds = Int32((timeout - Double(wholeSeconds)) * 1_000_000)
        var timeout = timeval(tv_sec: wholeSeconds, tv_usec: microseconds)
        _ = withUnsafePointer(to: &timeout) { ptr in
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, ptr, socklen_t(MemoryLayout<timeval>.size))
        }
        _ = withUnsafePointer(to: &timeout) { ptr in
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, ptr, socklen_t(MemoryLayout<timeval>.size))
        }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(socketPath.utf8CString)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
        guard pathBytes.count <= maxLen else {
            throw ClashAPIError.unixSocketError("socket 路径过长")
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { rawBuf in
            for (idx, byte) in pathBytes.enumerated() {
                rawBuf[idx] = UInt8(bitPattern: byte)
            }
        }

        let connectRes = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard connectRes == 0 else {
            throw ClashAPIError.unixSocketError("connect(\(socketPath)) errno \(errno)")
        }

        var headLines = [
            "\(method) \(requestTarget) HTTP/1.1",
            "Host: localhost",
            "Connection: close"
        ]
        for (key, value) in headers {
            let cleanKey = key.replacingOccurrences(of: "\r", with: "").replacingOccurrences(of: "\n", with: "")
            let cleanVal = value.replacingOccurrences(of: "\r", with: "").replacingOccurrences(of: "\n", with: "")
            let lower = cleanKey.lowercased()
            if lower == "host" || lower == "connection" || lower == "content-length" || cleanKey.isEmpty {
                continue
            }
            headLines.append("\(cleanKey): \(cleanVal)")
        }
        if !body.isEmpty || method == "PUT" || method == "POST" || method == "PATCH" {
            headLines.append("Content-Length: \(body.count)")
        }
        var wireData = Data((headLines.joined(separator: "\r\n") + "\r\n\r\n").utf8)
        if !body.isEmpty {
            wireData.append(body)
        }

        try wireData.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            var sent = 0
            while sent < wireData.count {
                let n = Darwin.write(fd, base.advanced(by: sent), wireData.count - sent)
                if n < 0 && errno == EINTR {
                    continue
                }
                if n <= 0 {
                    throw ClashAPIError.unixSocketError("write() errno \(errno)")
                }
                sent += n
            }
        }

        var rawResponse = Data()
        var buffer = [UInt8](repeating: 0, count: 8192)
        while true {
            let n = Darwin.read(fd, &buffer, buffer.count)
            if n < 0 && errno == EINTR {
                continue
            }
            if n > 0 {
                rawResponse.append(buffer, count: n)
                if rawResponse.count > 16 * 1024 * 1024 {
                    break
                }
            } else {
                break
            }
        }

        guard !rawResponse.isEmpty else {
            throw ClashAPIError.emptyResponse
        }

        let delimiter = Data([0x0D, 0x0A, 0x0D, 0x0A]) // \r\n\r\n
        guard let headerRange = rawResponse.range(of: delimiter) else {
            throw ClashAPIError.emptyResponse
        }
        let headerData = rawResponse[..<headerRange.lowerBound]
        var bodyData = Data(rawResponse[headerRange.upperBound...])
        let headerText = String(decoding: headerData, as: UTF8.self)
        let headerLines = headerText.components(separatedBy: "\r\n")
        guard let statusLine = headerLines.first else {
            throw ClashAPIError.emptyResponse
        }
        let statusParts = statusLine.split(separator: " ", maxSplits: 2)
        guard statusParts.count >= 2, let statusCode = Int(statusParts[1]) else {
            throw ClashAPIError.emptyResponse
        }

        var isChunked = false
        for line in headerLines.dropFirst() {
            if let colon = line.firstIndex(of: ":") {
                let key = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                let val = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces).lowercased()
                if key == "transfer-encoding" && val.contains("chunked") {
                    isChunked = true
                }
            }
        }
        if isChunked {
            bodyData = decodeChunkedBody(bodyData)
        }

        guard (200...299).contains(statusCode) else {
            let msg = String(decoding: bodyData, as: UTF8.self)
            throw ClashAPIError.httpStatus(statusCode, msg)
        }
        return bodyData
    }

    private static func decodeChunkedBody(_ data: Data) -> Data {
        var result = Data()
        var cursor = data.startIndex
        let crlf = Data([0x0D, 0x0A])
        while cursor < data.endIndex {
            guard let lineEnd = data.range(of: crlf, in: cursor..<data.endIndex) else {
                break
            }
            let sizeStr = String(decoding: data[cursor..<lineEnd.lowerBound], as: UTF8.self)
                .split(separator: ";")
                .first
                .map { String($0).trimmingCharacters(in: .whitespaces) } ?? ""
            guard let chunkSize = Int(sizeStr, radix: 16) else {
                break
            }
            cursor = lineEnd.upperBound
            if chunkSize == 0 {
                break
            }
            let chunkEnd = min(data.endIndex, cursor + chunkSize)
            result.append(data[cursor..<chunkEnd])
            cursor = chunkEnd
            if cursor + 2 <= data.endIndex && data[cursor..<(cursor + 2)] == crlf {
                cursor += 2
            }
        }
        return result
    }

    public func getVersion() async throws -> ClashVersion {
        let req = try makeRequest(path: "/version")
        let data = try await send(req)
        return try decoder.decode(ClashVersion.self, from: data)
    }

    public func getConfigs() async throws -> ClashConfigSnapshot {
        let req = try makeRequest(path: "/configs")
        let data = try await send(req)
        return try decoder.decode(ClashConfigSnapshot.self, from: data)
    }

    public func getProxies() async throws -> [String: ClashProxyInfo] {
        let req = try makeRequest(path: "/proxies")
        let data = try await send(req)
        return try decoder.decode(ClashProxiesResponse.self, from: data).proxies
    }

    public func getRules() async throws -> [ClashRuleInfo] {
        let req = try makeRequest(path: "/rules")
        let data = try await send(req)
        return try decoder.decode(ClashRulesResponse.self, from: data).rules
    }

    public func getRuleProviders() async throws -> [String: ClashRuleProviderInfo] {
        let req = try makeRequest(path: "/providers/rules")
        let data = try await send(req)
        return try decoder.decode(ClashRuleProvidersResponse.self, from: data).providers
    }

    public func refreshRuleProvider(name: String) async throws {
        let encoded = Self.encodePathSegment(name)
        let req = try makeRequest(path: "/providers/rules/\(encoded)", method: "PUT")
        _ = try await send(req)
    }

    public func reloadConfig(path: String) async throws {
        var req = try makeRequest(
            path: "/configs",
            method: "PUT",
            queryItems: [URLQueryItem(name: "force", value: "true")]
        )
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        let body = try JSONSerialization.data(withJSONObject: ["path": path])
        req.httpBody = body
        _ = try await send(req)
    }

    public func reloadConfig(payload: String, force: Bool = false) async throws {
        var req = try makeRequest(
            path: "/configs",
            method: "PUT",
            queryItems: [URLQueryItem(name: "force", value: force ? "true" : "false")]
        )
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONSerialization.data(withJSONObject: ["payload": payload])
        _ = try await send(req)
    }

    public func patchConfig(_ payload: [String: Any]) async throws {
        var req = try makeRequest(path: "/configs", method: "PATCH")
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONSerialization.data(withJSONObject: payload)
        _ = try await send(req)
    }

    public func getConnections() async throws -> ClashConnectionsSnapshot {
        let req = try makeRequest(path: "/connections")
        let data = try await send(req)
        return try decoder.decode(ClashConnectionsSnapshot.self, from: data)
    }

    public func closeConnection(id: String) async throws {
        let encoded = Self.encodePathSegment(id)
        let req = try makeRequest(path: "/connections/\(encoded)", method: "DELETE")
        _ = try await send(req)
    }

    public func closeConnections(matching predicate: @Sendable (ClashConnection) -> Bool) async throws -> Int {
        let snapshot = try await getConnections()
        let targets = (snapshot.connections ?? []).filter(predicate)
        var closed = 0
        for conn in targets {
            do {
                try await closeConnection(id: conn.id)
                closed += 1
            } catch ClashAPIError.httpStatus(404, _) {
                continue
            }
        }
        return closed
    }

    // MARK: - Rule & Outbound Placement Verification

    public static func evaluateRulePlacement(
        rules: [ClashRuleInfo],
        providers: [String: ClashRuleProviderInfo],
        proxies: [String: ClashProxyInfo],
        settings: AppSettings,
        expectedMinRuleCount: Int = 0
    ) -> RulePlacementEvaluation {
        let providerName = settings.ruleProviderName.trimmingCharacters(in: .whitespacesAndNewlines)
        let wgName = settings.wgOutboundName.trimmingCharacters(in: .whitespacesAndNewlines)

        let provider = providers[providerName]
        let providerExists = provider != nil
        let providerBehaviorValid = provider.map {
            let vehicle = $0.vehicleType.lowercased()
            return $0.behavior.lowercased() == "classical" && (vehicle == "file" || vehicle == "inline")
        } ?? false
        let providerRuleCount = provider?.ruleCount ?? 0
        let providerHasExpectedRules = (expectedMinRuleCount <= 0) || (providerRuleCount >= expectedMinRuleCount)

        let outboundInfo = proxies[wgName]
        let outboundType = outboundInfo?.type ?? ""
        let outboundIsDirectLeaf = outboundInfo.map { !$0.isFallbackOrGroup && $0.type.uppercased() != "DIRECT" && $0.type.uppercased() != "REJECT" } ?? false

        let matchedRulePair = rules.enumerated().first { _, rule in
            rule.normalizedType == "ruleset" && rule.payload == providerName && !rule.isDisabled
        }
        let ruleExists = matchedRulePair != nil
        let ruleIndex = matchedRulePair?.offset
        let targetMatchesWireGuard = matchedRulePair?.element.proxy == wgName && !wgName.isEmpty

        var blocking: [String] = []
        if let idx = ruleIndex {
            for preceding in rules.prefix(idx) where !preceding.isDisabled {
                if isAllowedPrecedingRule(
                    preceding,
                    allowLAN: settings.allowLAN,
                    blockRuleProviderName: settings.blockRuleProviderName
                ) {
                    continue
                }
                blocking.append("\(preceding.type),\(preceding.payload),\(preceding.proxy)")
            }
        }
        let isTopPlaced = ruleExists && blocking.isEmpty

        var issues: [String] = []
        if !providerExists {
            issues.append("未找到规则集 '\(providerName)'")
        } else if !providerBehaviorValid {
            issues.append("规则集 '\(providerName)' 须为 file/inline + classical 类型")
        } else if !providerHasExpectedRules {
            issues.append("规则集 '\(providerName)' 已加载但规则数为 \(providerRuleCount)（预期至少 \(expectedMinRuleCount) 条）")
        }
        if wgName.isEmpty {
            issues.append("尚未指定 WireGuard 出站")
        } else if outboundInfo == nil {
            issues.append("未找到出站 '\(wgName)'")
        } else if !outboundIsDirectLeaf {
            issues.append("出站 '\(wgName)' 类型为 \(outboundType)，不可为可回退策略组")
        }
        if !ruleExists {
            issues.append("规则列表缺少 RULE-SET,\(providerName),\(wgName)")
        } else if !targetMatchesWireGuard {
            let actualProxy = matchedRulePair?.element.proxy ?? ""
            issues.append("置顶规则目标为 '\(actualProxy)'，应为 '\(wgName)'")
        } else if !isTopPlaced {
            issues.append("置顶规则前存在可能放行流量的规则: \(blocking.prefix(3).joined(separator: "; "))")
        }

        let summary = issues.isEmpty ? "置顶规则与 WireGuard 出站校验通过" : issues.joined(separator: "；")

        return RulePlacementEvaluation(
            providerExists: providerExists,
            providerBehaviorValid: providerBehaviorValid,
            providerRuleCount: providerRuleCount,
            providerHasExpectedRules: providerHasExpectedRules,
            ruleExists: ruleExists,
            ruleIndex: ruleIndex,
            isTopPlaced: isTopPlaced,
            targetMatchesWireGuard: targetMatchesWireGuard,
            outboundIsDirectLeaf: outboundIsDirectLeaf,
            outboundType: outboundType,
            blockingRulesBefore: blocking,
            summary: summary
        )
    }

    private static func isAllowedPrecedingRule(
        _ rule: ClashRuleInfo,
        allowLAN: Bool,
        blockRuleProviderName: String = ""
    ) -> Bool {
        let normType = rule.normalizedType
        let payloadLower = rule.payload.lowercased()
        let blockProviderLower = blockRuleProviderName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

        // RouteGuard's own REJECT block-list rule-set is strictly stricter than WG routing
        if !blockProviderLower.isEmpty && normType == "ruleset" && payloadLower == blockProviderLower && rule.proxy.uppercased() == "REJECT" {
            return true
        }

        // Single-host /32 direct endpoint rules (e.g., WireGuard server endpoint added by FlClash)
        if normType == "ipcidr" && payloadLower.hasSuffix("/32") {
            return true
        }
        // Only allow LAN/private rules before managed-apps when allowLAN is explicitly enabled
        if allowLAN {
            if normType == "ruleset" && (payloadLower == "private" || payloadLower == "lancidr" || payloadLower == "lan") {
                return true
            }
            if normType == "geoip" && payloadLower == "lan" {
                return true
            }
            if normType == "ipcidr" && isPrivateCIDR(payloadLower) {
                return true
            }
        }
        return false
    }

    public static func isPrivateCIDR(_ payload: String) -> Bool {
        let lower = payload.lowercased()
        let ipv4Prefixes = ["10.", "127.", "192.168.", "169.254.", "224.", "255."]
        if ipv4Prefixes.contains(where: { lower.hasPrefix($0) }) {
            return true
        }
        if lower.contains(":") {
            let ipv6Prefixes = ["fc", "fd", "fe80:", "::1"]
            if ipv6Prefixes.contains(where: { lower.hasPrefix($0) }) {
                return true
            }
        }
        if lower.hasPrefix("172.") {
            let parts = lower.dropFirst(4).split(separator: ".", maxSplits: 1)
            if let second = parts.first, let octet = Int(second), (16...31).contains(octet) {
                return true
            }
        }
        return false
    }
}
