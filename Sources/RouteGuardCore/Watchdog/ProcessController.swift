import Foundation
import Darwin

public struct ProcessSignalSummary: Sendable {
    public var affectedPIDs: [pid_t]
    public var affectedAppIDs: [String]
    public var failures: [(pid_t, Int32)]

    public init(affectedPIDs: [pid_t], affectedAppIDs: [String], failures: [(pid_t, Int32)]) {
        self.affectedPIDs = affectedPIDs
        self.affectedAppIDs = affectedAppIDs
        self.failures = failures
    }
}

/// Manages freezing (SIGSTOP), resuming (SIGCONT), and force-quitting (SIGTERM/SIGKILL)
/// processes belonging to managed applications, with safeguards against signalling system or core PIDs.
public final class ProcessController: @unchecked Sendable {
    private let lock = NSLock()
    private var frozenPIDs: Set<pid_t> = []

    private static let protectedPathPrefixes = [
        "/System/",
        "/usr/",
        "/bin/",
        "/sbin/",
        "/Library/PrivilegedHelperTools/",
        "/Library/Application Support/clash-verge-service/",
        "/Library/Application Support/RouteGuard/",
        "/Applications/FlClash.app",
        "/Applications/Clash Verge.app"
    ]

    public init() {}

    public func currentFrozenPIDs() -> [pid_t] {
        lock.lock()
        defer { lock.unlock() }
        return Array(frozenPIDs).sorted()
    }

    public func isFrozen(pid: pid_t) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return frozenPIDs.contains(pid)
    }

    @discardableResult
    public func freeze(apps: [ManagedApp]) -> ProcessSignalSummary {
        let targets = findTargetProcesses(for: apps.filter(\.enabled))
        var signalled: [pid_t] = []
        var appIDs = Set<String>()
        var failures: [(pid_t, Int32)] = []

        for (pid, app) in targets {
            if Darwin.kill(pid, SIGSTOP) == 0 {
                lock.lock()
                frozenPIDs.insert(pid)
                lock.unlock()
                signalled.append(pid)
                appIDs.insert(app.id)
            } else {
                failures.append((pid, errno))
            }
        }
        return ProcessSignalSummary(affectedPIDs: signalled, affectedAppIDs: Array(appIDs), failures: failures)
    }

    @discardableResult
    public func forceQuit(apps: [ManagedApp]) -> ProcessSignalSummary {
        let enabledApps = apps.filter(\.enabled)
        let targets = findTargetProcesses(for: enabledApps)
        var signalled: [pid_t] = []
        var appIDs = Set<String>()
        var failures: [(pid_t, Int32)] = []

        for (pid, app) in targets {
            if Darwin.kill(pid, SIGTERM) == 0 {
                signalled.append(pid)
                appIDs.insert(app.id)
            } else {
                failures.append((pid, errno))
            }
        }

        if !signalled.isEmpty {
            let pidsToVerify = signalled
            DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 0.35) {
                for pid in pidsToVerify {
                    guard Darwin.kill(pid, 0) == 0 else { continue }
                    // Verify PID was not recycled to an unrelated process before sending SIGKILL
                    if let currentPath = Self.listProcessPath(for: pid),
                       !Self.isProtectedSystemOrClashPath(currentPath),
                       AppPathMatcher.match(processPath: currentPath, apps: enabledApps) != nil {
                        _ = Darwin.kill(pid, SIGKILL)
                    }
                }
            }
        }

        return ProcessSignalSummary(affectedPIDs: signalled, affectedAppIDs: Array(appIDs), failures: failures)
    }

    @discardableResult
    public func resumeAllFrozen() -> ProcessSignalSummary {
        lock.lock()
        let pids = Array(frozenPIDs)
        frozenPIDs.removeAll()
        lock.unlock()

        var resumed: [pid_t] = []
        var failures: [(pid_t, Int32)] = []
        for pid in pids {
            if Darwin.kill(pid, SIGCONT) == 0 {
                resumed.append(pid)
            } else if errno != ESRCH {
                failures.append((pid, errno))
            }
        }
        return ProcessSignalSummary(affectedPIDs: resumed, affectedAppIDs: [], failures: failures)
    }

    public func findTargetProcesses(for apps: [ManagedApp]) -> [(pid: pid_t, app: ManagedApp)] {
        guard !apps.isEmpty else { return [] }
        let selfPID = ProcessInfo.processInfo.processIdentifier
        let allPaths = Self.listProcessPaths()
        var matched: [(pid: pid_t, app: ManagedApp)] = []

        for (pid, path) in allPaths {
            guard pid > 1, pid != selfPID else { continue }
            if Self.isProtectedSystemOrClashPath(path) {
                continue
            }
            if let app = AppPathMatcher.match(processPath: path, apps: apps) {
                matched.append((pid: pid, app: app))
            }
        }
        return matched
    }

    public static func isProtectedSystemOrClashPath(_ path: String) -> Bool {
        let normalized = ManagedApp.normalizePath(path)
        if normalized == GuardianConstants.legacyInstallDir {
            return true
        }
        let bundleURL = Bundle.main.bundleURL.standardizedFileURL
        if bundleURL.pathExtension == "app" {
            let selfBundlePath = ManagedApp.normalizePath(bundleURL.path)
            if !selfBundlePath.isEmpty && (normalized == selfBundlePath || normalized.hasPrefix(selfBundlePath + "/")) {
                return true
            }
        }
        for prefix in protectedPathPrefixes where normalized.hasPrefix(prefix) {
            return true
        }
        let baseName = URL(fileURLWithPath: normalized).lastPathComponent
        if CoreProcessMonitor.knownCoreNames.contains(baseName) {
            return true
        }
        return false
    }

    public static func listProcessPaths() -> [(pid: pid_t, path: String)] {
        let estimatedCount = proc_listallpids(nil, 0)
        let capacity = max(Int(estimatedCount) + 64, 512)
        var pids = [pid_t](repeating: 0, count: capacity)
        let byteSize = Int32(capacity * MemoryLayout<pid_t>.stride)
        let bytesReturned = proc_listallpids(&pids, byteSize)
        guard bytesReturned > 0 else { return [] }

        let count = Int(bytesReturned) / MemoryLayout<pid_t>.stride
        var results: [(pid: pid_t, path: String)] = []
        results.reserveCapacity(count)

        var pathBuffer = [CChar](repeating: 0, count: 4096) // 4 * MAXPATHLEN
        for i in 0..<count {
            let pid = pids[i]
            guard pid > 0 else { continue }
            let len = proc_pidpath(pid, &pathBuffer, UInt32(pathBuffer.count))
            if len > 0 {
                let bytes = pathBuffer[0..<Int(len)].map { UInt8(bitPattern: $0) }
                let path = String(decoding: bytes, as: UTF8.self)
                if !path.isEmpty {
                    results.append((pid: pid, path: path))
                }
            }
        }
        return results
    }

    public static func listProcessPath(for pid: pid_t) -> String? {
        guard pid > 0 else { return nil }
        var pathBuffer = [CChar](repeating: 0, count: 4096)
        let len = proc_pidpath(pid, &pathBuffer, UInt32(pathBuffer.count))
        guard len > 0 else { return nil }
        let bytes = pathBuffer[0..<Int(len)].map { UInt8(bitPattern: $0) }
        let path = String(decoding: bytes, as: UTF8.self)
        return path.isEmpty ? nil : path
    }
}
