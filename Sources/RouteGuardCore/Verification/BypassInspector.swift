import Foundation
import Darwin

public struct KnownClashSocket: Hashable, Sendable {
    public var protocolName: String
    public var sourcePort: String

    public init(protocolName: String, sourcePort: String) {
        self.protocolName = protocolName.uppercased()
        self.sourcePort = sourcePort
    }
}

public struct ActiveTUNInterface: Hashable, Sendable {
    public var name: String
    public var address: String

    public init(name: String, address: String) {
        self.name = name
        self.address = address
    }
}

public enum BypassInspector {
    private static let inactiveTCPStates: Set<String> = [
        "LISTEN", "CLOSED", "CLOSE_WAIT", "TIME_WAIT", "FIN_WAIT_1", "FIN_WAIT_2", "CLOSING", "LAST_ACK"
    ]

    public static func liveUTUNInterfaces() -> [ActiveTUNInterface] {
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPtr) == 0, let first = ifaddrPtr else {
            return []
        }
        defer { freeifaddrs(first) }

        var results: [ActiveTUNInterface] = []
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let current = cursor {
            let flags = current.pointee.ifa_flags
            let isUpAndRunning = (flags & UInt32(IFF_UP)) != 0 && (flags & UInt32(IFF_RUNNING)) != 0
            let name = String(cString: current.pointee.ifa_name)
            if isUpAndRunning, name.hasPrefix("utun"), let addr = current.pointee.ifa_addr {
                let family = Int32(addr.pointee.sa_family)
                if family == AF_INET || family == AF_INET6 {
                    var hostBuffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                    let length = socklen_t(addr.pointee.sa_len)
                    if getnameinfo(addr, length, &hostBuffer, socklen_t(hostBuffer.count), nil, 0, NI_NUMERICHOST) == 0 {
                        let nullIdx = hostBuffer.firstIndex(of: 0) ?? hostBuffer.endIndex
                        let ip = String(decoding: hostBuffer[..<nullIdx].map { UInt8(bitPattern: $0) }, as: UTF8.self)
                        if !ip.isEmpty {
                            let cleaned = ip.split(separator: "%").first.map(String.init) ?? ip
                            results.append(ActiveTUNInterface(name: name, address: cleaned))
                        }
                    }
                }
            }
            cursor = current.pointee.ifa_next
        }
        return results
    }

    /// Verifies that Clash's TUN interface is genuinely UP and bound in the macOS kernel.
    /// FlClash's main Stop button calls `StopListener`/`closeTunListener`, tearing down `utun*`
    /// while leaving `/configs` returning `tun.enable == true`.
    public static func isTUNInterfaceActive(
        device: String?,
        configuredCIDRs: [String],
        liveInterfaces: [ActiveTUNInterface]? = nil
    ) -> Bool {
        let interfaces = (liveInterfaces ?? liveUTUNInterfaces())
            .filter { !GuardianConstants.guardianTUNIPs.contains($0.address) }
        let expectedIPs = Set(configuredCIDRs.compactMap { cidr -> String? in
            let host = cidr.split(separator: "/").first.map(String.init)?.trimmingCharacters(in: .whitespacesAndNewlines)
            return (host?.isEmpty == false) ? host : nil
        })

        if !expectedIPs.isEmpty {
            return interfaces.contains { expectedIPs.contains($0.address) }
        }
        if let device = device?.trimmingCharacters(in: .whitespacesAndNewlines),
           !device.isEmpty,
           device.lowercased().hasPrefix("utun") {
            return interfaces.contains { $0.name == device && !$0.address.hasPrefix("fe80:") }
        }
        // On macOS, custom TUN device names (e.g. Clash Verge's "SakuraiTunnel" / "Meta") map to kernel utunN with IPv4.
        // Ignore Apple's system utun0..N interfaces which only carry link-local IPv6 (fe80::).
        return interfaces.contains { !$0.address.contains(":") && !$0.address.isEmpty }
    }

    public static func knownSockets(from snapshot: ClashConnectionsSnapshot) -> Set<KnownClashSocket> {
        var result = Set<KnownClashSocket>()
        for conn in snapshot.connections ?? [] {
            guard let proto = conn.metadata.network, !proto.isEmpty,
                  let port = conn.metadata.sourcePort, !port.isEmpty else {
                continue
            }
            result.insert(KnownClashSocket(protocolName: proto, sourcePort: port))
        }
        return result
    }
    /// Collects local IPv4/IPv6 addresses bound to `utun*` interfaces as well as Clash's configured TUN CIDRs.
    public static func activeTUNLocalIPs(configuredCIDRs: [String] = []) -> Set<String> {
        var ips = Set<String>()

        for cidr in configuredCIDRs {
            let hostPart = cidr.split(separator: "/").first.map(String.init) ?? cidr
            if !hostPart.isEmpty {
                ips.insert(hostPart)
            }
        }

        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPtr) == 0, let first = ifaddrPtr else {
            return ips
        }
        defer { freeifaddrs(first) }

        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let current = cursor {
            let name = String(cString: current.pointee.ifa_name)
            if name.hasPrefix("utun"), let addr = current.pointee.ifa_addr {
                let family = Int32(addr.pointee.sa_family)
                if family == AF_INET || family == AF_INET6 {
                    var hostBuffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                    let length = socklen_t(addr.pointee.sa_len)
                    if getnameinfo(addr, length, &hostBuffer, socklen_t(hostBuffer.count), nil, 0, NI_NUMERICHOST) == 0 {
                        let nullIdx = hostBuffer.firstIndex(of: 0) ?? hostBuffer.endIndex
                        let ip = String(decoding: hostBuffer[..<nullIdx].map { UInt8(bitPattern: $0) }, as: UTF8.self)
                        if !ip.isEmpty {
                            // Strip IPv6 zone index if present
                            let cleaned = ip.split(separator: "%").first.map(String.init) ?? ip
                            ips.insert(cleaned)
                        }
                    }
                }
            }
            cursor = current.pointee.ifa_next
        }

        return ips
    }

    public static func scan(
        apps: [ManagedApp],
        tunAddresses: [String],
        allowLAN: Bool,
        knownClashSockets: Set<KnownClashSocket> = [],
        now: Date = Date()
    ) async -> [BypassSuspect] {
        let enabledApps = apps.filter(\.enabled)
        guard !enabledApps.isEmpty else { return [] }

        let targets = ProcessController().findTargetProcesses(for: enabledApps)
        let targetPIDs = Array(Set(targets.map(\.pid))).sorted()
        guard !targetPIDs.isEmpty else { return [] }

        let tunIPs = activeTUNLocalIPs(configuredCIDRs: tunAddresses)
        let pidPaths = Dictionary(
            targets.map { ($0.pid, ProcessController.listProcessPath(for: $0.pid) ?? $0.app.bundlePath) },
            uniquingKeysWith: { first, _ in first }
        )
        let pidsCSV = targetPIDs.map(String.init).joined(separator: ",")

        return await Task.detached(priority: .utility) {
            let task = Process()
            task.executableURL = URL(fileURLWithPath: "/usr/sbin/lsof")
            task.arguments = ["-nP", "-i", "-a", "-p", pidsCSV, "-F", "pcfnPT"]
            let pipe = Pipe()
            task.standardOutput = pipe
            task.standardError = FileHandle.nullDevice

            guard (try? task.run()) != nil else { return [] }
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            task.waitUntilExit()
            let output = String(decoding: data, as: UTF8.self)
            return parseLsofOutput(
                output,
                pidToPath: pidPaths,
                apps: enabledApps,
                tunLocalIPs: tunIPs,
                allowLAN: allowLAN,
                knownClashSockets: knownClashSockets,
                now: now
            )
        }.value
    }

    /// Pure parser for `lsof -nP -i -F pcfnPT` output.
    public static func parseLsofOutput(
        _ output: String,
        pidToPath: [pid_t: String],
        apps: [ManagedApp],
        tunLocalIPs: Set<String>,
        allowLAN: Bool,
        knownClashSockets: Set<KnownClashSocket> = [],
        now: Date = Date()
    ) -> [BypassSuspect] {
        struct PendingSocket {
            var pid: pid_t
            var command: String
            var fd: String
            var protocolName: String = ""
            var name: String = ""
            var state: String = ""
        }

        var suspects: [BypassSuspect] = []
        var currentPID: pid_t?
        var currentCommand: String = ""
        var pending: PendingSocket?

        func flushPending() {
            guard let sock = pending else { return }
            pending = nil

            guard !sock.name.isEmpty,
                  let path = pidToPath[sock.pid],
                  let matchedApp = AppPathMatcher.match(processPath: path, apps: apps),
                  matchedApp.enabled else {
                return
            }

            if inactiveTCPStates.contains(sock.state.uppercased()) {
                return
            }

            let (localEndpoint, remoteEndpoint) = splitEndpoints(sock.name)
            let localIP = extractIP(fromEndpoint: localEndpoint)
            let localPort = extractPort(fromEndpoint: localEndpoint)
            let remoteIP = extractIP(fromEndpoint: remoteEndpoint)

            // Wildcard / unbound sockets or loopback
            if localIP.isEmpty || localIP == "*" || TrafficAggregator.isLoopbackIP(localIP) {
                return
            }
            // Multicast / link-local
            if isLinkLocalOrMulticast(localIP) || (!remoteIP.isEmpty && isLinkLocalOrMulticast(remoteIP)) {
                return
            }
            // Socket routed through Clash TUN interface
            if tunLocalIPs.contains(localIP) {
                return
            }
            // Traffic targeting Clash fake-ip range (198.18.0.0/15) always enters Clash TUN
            if !remoteIP.isEmpty && isClashFakeIP(remoteIP) {
                return
            }
            // Socket already observed and handled inside Clash /connections
            if !localPort.isEmpty && knownClashSockets.contains(KnownClashSocket(protocolName: sock.protocolName, sourcePort: localPort)) {
                return
            }
            // Allowed LAN traffic when allowLAN is enabled
            if allowLAN && !remoteIP.isEmpty && TrafficAggregator.isPrivateOrLinkLocalIP(remoteIP) {
                return
            }
            // If there is no remote endpoint (unconnected UDP bound to specific IP without peer), skip unless remote exists
            if remoteEndpoint.isEmpty && sock.protocolName.uppercased() == "TCP" {
                return
            }
            // Connected/bound socket on a non-TUN local IP (e.g. en0 physical IP) is a potential bypass!
            if remoteEndpoint.isEmpty && sock.protocolName.uppercased() == "UDP" && localIP == "*" {
                return
            }

            suspects.append(
                BypassSuspect(
                    pid: sock.pid,
                    command: sock.command,
                    fd: sock.fd,
                    protocolName: sock.protocolName,
                    localEndpoint: localEndpoint,
                    remoteEndpoint: remoteEndpoint,
                    state: sock.state,
                    appID: matchedApp.id,
                    appName: matchedApp.name,
                    detectedAt: now
                )
            )
        }

        for rawLine in output.split(separator: "\n", omittingEmptySubsequences: true) {
            let line = String(rawLine)
            guard let tag = line.first else { continue }
            let value = String(line.dropFirst())

            switch tag {
            case "p":
                flushPending()
                currentPID = pid_t(value)
                currentCommand = ""
            case "c":
                currentCommand = value
            case "f":
                flushPending()
                if let pid = currentPID {
                    pending = PendingSocket(pid: pid, command: currentCommand, fd: value)
                }
            case "P":
                pending?.protocolName = value
            case "n":
                pending?.name = value
            case "T":
                if value.hasPrefix("ST=") {
                    pending?.state = String(value.dropFirst(3))
                }
            default:
                break
            }
        }
        flushPending()

        return suspects
    }

    private static func splitEndpoints(_ name: String) -> (local: String, remote: String) {
        if let range = name.range(of: "->") {
            let local = String(name[..<range.lowerBound])
            let remote = String(name[range.upperBound...])
            return (local, remote)
        }
        return (name, "")
    }

    private static func extractIP(fromEndpoint endpoint: String) -> String {
        let trimmed = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed != "*", trimmed != "*:*" else { return "" }

        if trimmed.hasPrefix("[") {
            if let closeBracket = trimmed.firstIndex(of: "]") {
                let inner = String(trimmed[trimmed.index(after: trimmed.startIndex)..<closeBracket])
                return inner.split(separator: "%").first.map(String.init) ?? inner
            }
        }
        if let colon = trimmed.lastIndex(of: ":") {
            let host = String(trimmed[..<colon])
            return host.split(separator: "%").first.map(String.init) ?? host
        }
        return trimmed
    }

    private static func extractPort(fromEndpoint endpoint: String) -> String {
        let trimmed = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let colon = trimmed.lastIndex(of: ":") else { return "" }
        let port = String(trimmed[trimmed.index(after: colon)...])
        return port == "*" ? "" : port
    }

    private static func isClashFakeIP(_ ip: String) -> Bool {
        ip.hasPrefix("198.18.") || ip.hasPrefix("198.19.")
    }

    private static func isLinkLocalOrMulticast(_ ip: String) -> Bool {
        let lower = ip.lowercased()
        if lower.hasPrefix("169.254.") {
            return true
        }
        if lower.contains(":") && (lower.hasPrefix("fe80:") || lower.hasPrefix("ff")) {
            return true
        }
        if let firstOctetStr = lower.split(separator: ".").first, let firstOctet = Int(firstOctetStr), (224...239).contains(firstOctet) {
            return true
        }
        return false
    }
}
