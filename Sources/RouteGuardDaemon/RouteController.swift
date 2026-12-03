import Foundation
import RouteGuardCore

/// Manages Guardian's non-colliding split IPv4/IPv6 routes in the macOS kernel routing table.
final class RouteController: @unchecked Sendable {
    private let lock = NSLock()
    private var overrideRoutesApplied = false
    private var lastAppliedInterface: String?

    var isOverrideEngaged: Bool {
        lock.lock()
        defer { lock.unlock() }
        return overrideRoutesApplied
    }

    /// Immediately engages Guardian override routes (non-colliding with Clash's 1/8..128/1).
    /// Applies `128.0.0.0/2` and `192.0.0.0/2` first (~3ms), then the remaining 14 IPv4 split routes.
    /// IPv6 override routes are installed only when the host actually has a non-TUN IPv6 default route.
    /// Does NOT install `0.0.0.0/1` (preserving DHCP `0.0.0.0/8` and avoiding any route hijack when yielded).
    func engageOverrideRoutes(guardianInterface: String) {
        lock.lock()
        defer { lock.unlock() }

        let gateway = GuardianConstants.guardianIPv4
        // Step 1: fast-path upper IPv4 in parallel
        runRoutesInParallel([
            ["-n", "add", "-net", "128.0.0.0/2", gateway],
            ["-n", "add", "-net", "192.0.0.0/2", gateway]
        ], fallbackChange: true)

        // Step 2: lower IPv4 split routes (+ IPv6 split routes only if host has IPv6 default route)
        var remaining: [[String]] = GuardianRouteTable.ipv4LowerSplitRoutes.map { cidr in
            ["-n", "add", "-net", cidr, gateway]
        }
        if hasNonTUNIPv6DefaultRoute() {
            remaining.append(contentsOf: GuardianRouteTable.ipv6OverrideRoutes.map { cidr in
                ["-n", "add", "-inet6", cidr, "-interface", guardianInterface]
            })
        }
        runRoutesInParallel(remaining, fallbackChange: true)

        overrideRoutesApplied = true
        lastAppliedInterface = guardianInterface
    }

    /// Removes all Guardian routes (override + underlay), restoring macOS routing table to stock.
    func disengageAllRoutes() {
        lock.lock()
        defer { lock.unlock() }

        var deletes: [[String]] = (GuardianRouteTable.ipv4OverrideRoutes + GuardianRouteTable.ipv4UnderlayRoutes).map { cidr in
            ["-n", "delete", "-net", cidr]
        }
        deletes.append(contentsOf: GuardianRouteTable.ipv6OverrideRoutes.map { cidr in
            ["-n", "delete", "-inet6", cidr]
        })
        runRoutesInParallel(deletes, fallbackChange: false)

        overrideRoutesApplied = false
    }

    /// Ensures routes are actually present when engaged (handles Wi-Fi sleep/wake or interface resets).
    func verifyOverrideRoutesPresent(guardianInterface: String) {
        lock.lock()
        let engaged = overrideRoutesApplied
        let prevInterface = lastAppliedInterface
        lock.unlock()

        guard engaged else { return }
        if prevInterface != guardianInterface || !isRoutePointingToGuardian(testIP: "128.0.0.1") {
            engageOverrideRoutes(guardianInterface: guardianInterface)
        }
    }

    func flushSystemDNSCache() {
        runCommand("/usr/bin/dscacheutil", arguments: ["-flushcache"])
        runCommand("/usr/bin/killall", arguments: ["-HUP", "mDNSResponder"])
    }

    private static let sanitizedChildEnvironment: [String: String] = [
        "PATH": "/usr/sbin:/sbin:/usr/bin:/bin",
        "HOME": GuardianConstants.runtimeDir,
        "TMPDIR": GuardianConstants.runtimeDir
    ]

    private func hasNonTUNIPv6DefaultRoute() -> Bool {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/sbin/route")
        proc.arguments = ["-n", "get", "-inet6", "default"]
        proc.environment = Self.sanitizedChildEnvironment
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = FileHandle.nullDevice
        guard (try? proc.run()) != nil else { return false }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        proc.waitUntilExit()
        guard proc.terminationStatus == 0 else { return false }
        let out = String(decoding: data, as: UTF8.self)
        for line in out.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("interface:") {
                let iface = trimmed.dropFirst("interface:".count).trimmingCharacters(in: .whitespaces)
                return !iface.isEmpty && !iface.hasPrefix("utun") && iface != "lo0"
            }
        }
        return false
    }

    private func isRoutePointingToGuardian(testIP: String) -> Bool {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/sbin/route")
        proc.arguments = ["-n", "get", testIP]
        proc.environment = Self.sanitizedChildEnvironment
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = FileHandle.nullDevice
        guard (try? proc.run()) != nil else { return false }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        proc.waitUntilExit()
        let out = String(decoding: data, as: UTF8.self)
        return out.contains(GuardianConstants.guardianIPv4)
    }

    private func runRoutesInParallel(_ commands: [[String]], fallbackChange: Bool) {
        let group = DispatchGroup()
        let queue = DispatchQueue.global(qos: .userInteractive)
        for args in commands {
            group.enter()
            queue.async {
                self.runRoute(args, fallbackChange: fallbackChange)
                group.leave()
            }
        }
        group.wait()
    }

    private func runRoute(_ args: [String], fallbackChange: Bool) {
        let status = runCommand("/sbin/route", arguments: args)
        if status != 0 && fallbackChange && args.count >= 2 && args[1] == "add" {
            var changeArgs = args
            changeArgs[1] = "change"
            _ = runCommand("/sbin/route", arguments: changeArgs)
        }
    }

    @discardableResult
    private func runCommand(_ executable: String, arguments: [String]) -> Int32 {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: executable)
        proc.arguments = arguments
        proc.environment = Self.sanitizedChildEnvironment
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        do {
            try proc.run()
            proc.waitUntilExit()
            return proc.terminationStatus
        } catch {
            return -1
        }
    }
}
