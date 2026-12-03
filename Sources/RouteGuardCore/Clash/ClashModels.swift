import Foundation

public struct ClashVersion: Codable, Sendable, Equatable {
    public var version: String
    public var meta: Bool?

    public init(version: String, meta: Bool? = nil) {
        self.version = version
        self.meta = meta
    }
}

public struct ClashTUNConfig: Codable, Sendable, Equatable {
    public var enable: Bool?
    public var device: String?
    public var stack: String?
    public var autoRoute: Bool?
    public var inet4Address: [String]?

    enum CodingKeys: String, CodingKey {
        case enable
        case device
        case stack
        case autoRoute = "auto-route"
        case inet4Address = "inet4-address"
    }

    public init(
        enable: Bool? = nil,
        device: String? = nil,
        stack: String? = nil,
        autoRoute: Bool? = nil,
        inet4Address: [String]? = nil
    ) {
        self.enable = enable
        self.device = device
        self.stack = stack
        self.autoRoute = autoRoute
        self.inet4Address = inet4Address
    }
}

public struct ClashConfigSnapshot: Codable, Sendable, Equatable {
    public var mode: String?
    public var ipv6: Bool?
    public var tun: ClashTUNConfig?
    public var findProcessMode: String?

    enum CodingKeys: String, CodingKey {
        case mode
        case ipv6
        case tun
        case findProcessMode = "find-process-mode"
    }

    public init(mode: String? = nil, ipv6: Bool? = nil, tun: ClashTUNConfig? = nil, findProcessMode: String? = nil) {
        self.mode = mode
        self.ipv6 = ipv6
        self.tun = tun
        self.findProcessMode = findProcessMode
    }
}

public struct ClashProxiesResponse: Codable, Sendable {
    public var proxies: [String: ClashProxyInfo]
}

public struct ClashProxyInfo: Codable, Sendable, Equatable, Identifiable {
    public var id: String { name }
    public var name: String
    public var type: String
    public var now: String?
    public var all: [String]?
    public var alive: Bool?

    public static let fallbackGroupTypes: Set<String> = [
        "selector", "fallback", "urltest", "url-test", "loadbalance", "load-balance", "relay"
    ]

    public var isFallbackOrGroup: Bool {
        Self.fallbackGroupTypes.contains(type.lowercased())
    }

    public var isWireGuard: Bool {
        type.lowercased() == "wireguard"
    }

    public init(name: String, type: String, now: String? = nil, all: [String]? = nil, alive: Bool? = nil) {
        self.name = name
        self.type = type
        self.now = now
        self.all = all
        self.alive = alive
    }
}

public struct ClashRuleExtra: Codable, Sendable, Equatable {
    public var disabled: Bool?
    public var hitCount: Int?
}

public struct ClashRulesResponse: Codable, Sendable {
    public var rules: [ClashRuleInfo]
}

public struct ClashRuleInfo: Codable, Sendable, Equatable {
    public var index: Int?
    public var type: String
    public var payload: String
    public var proxy: String
    public var size: Int?
    public var extra: ClashRuleExtra?

    public var isDisabled: Bool {
        extra?.disabled ?? false
    }

    public var normalizedType: String {
        type.lowercased().replacingOccurrences(of: "-", with: "").replacingOccurrences(of: "_", with: "")
    }

    public init(index: Int? = nil, type: String, payload: String, proxy: String, size: Int? = nil, extra: ClashRuleExtra? = nil) {
        self.index = index
        self.type = type
        self.payload = payload
        self.proxy = proxy
        self.size = size
        self.extra = extra
    }
}

public struct ClashRuleProvidersResponse: Codable, Sendable {
    public var providers: [String: ClashRuleProviderInfo]
}

public struct ClashRuleProviderInfo: Codable, Sendable, Equatable {
    public var name: String
    public var behavior: String
    public var format: String?
    public var vehicleType: String
    public var ruleCount: Int?
    public var updatedAt: String?

    public init(
        name: String,
        behavior: String,
        format: String? = nil,
        vehicleType: String,
        ruleCount: Int? = nil,
        updatedAt: String? = nil
    ) {
        self.name = name
        self.behavior = behavior
        self.format = format
        self.vehicleType = vehicleType
        self.ruleCount = ruleCount
        self.updatedAt = updatedAt
    }
}

public struct ClashConnectionsSnapshot: Codable, Sendable, Equatable {
    public var downloadTotal: Int64?
    public var uploadTotal: Int64?
    public var connections: [ClashConnection]?

    public init(downloadTotal: Int64? = nil, uploadTotal: Int64? = nil, connections: [ClashConnection]? = nil) {
        self.downloadTotal = downloadTotal
        self.uploadTotal = uploadTotal
        self.connections = connections
    }
}

public struct ClashConnection: Codable, Sendable, Equatable, Identifiable {
    public var id: String
    public var metadata: ClashConnectionMetadata
    public var upload: Int64
    public var download: Int64
    public var start: String?
    public var chains: [String]
    public var rule: String?
    public var rulePayload: String?

    /// Mihomo orders `chains` from actual egress proxy at index 0 up to the top-level group.
    public var actualOutbound: String {
        chains.first ?? ""
    }

    public init(
        id: String,
        metadata: ClashConnectionMetadata,
        upload: Int64,
        download: Int64,
        start: String? = nil,
        chains: [String],
        rule: String? = nil,
        rulePayload: String? = nil
    ) {
        self.id = id
        self.metadata = metadata
        self.upload = upload
        self.download = download
        self.start = start
        self.chains = chains
        self.rule = rule
        self.rulePayload = rulePayload
    }
}

public struct ClashConnectionMetadata: Codable, Sendable, Equatable {
    public var network: String?
    public var type: String?
    public var sourceIP: String?
    public var destinationIP: String?
    public var sourcePort: String?
    public var destinationPort: String?
    public var host: String?
    public var dnsMode: String?
    public var processPath: String?
    public var process: String?
    public var sniffHost: String?
    public var remoteDestination: String?

    public init(
        network: String? = nil,
        type: String? = nil,
        sourceIP: String? = nil,
        destinationIP: String? = nil,
        sourcePort: String? = nil,
        destinationPort: String? = nil,
        host: String? = nil,
        dnsMode: String? = nil,
        processPath: String? = nil,
        process: String? = nil,
        sniffHost: String? = nil,
        remoteDestination: String? = nil
    ) {
        self.network = network
        self.type = type
        self.sourceIP = sourceIP
        self.destinationIP = destinationIP
        self.sourcePort = sourcePort
        self.destinationPort = destinationPort
        self.host = host
        self.dnsMode = dnsMode
        self.processPath = processPath
        self.process = process
        self.sniffHost = sniffHost
        self.remoteDestination = remoteDestination
    }

    public var displayHost: String {
        if let host, !host.isEmpty { return host }
        if let sniffHost, !sniffHost.isEmpty { return sniffHost }
        if let remoteDestination, !remoteDestination.isEmpty { return remoteDestination }
        if let destinationIP, !destinationIP.isEmpty { return destinationIP }
        return "unknown"
    }
}

public struct ClashDelayResponse: Codable, Sendable {
    public var delay: Int?
    public var message: String?
}
