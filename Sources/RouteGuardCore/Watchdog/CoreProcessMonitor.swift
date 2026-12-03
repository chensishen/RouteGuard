import Foundation
import Darwin

public struct CoreProcessInfo: Equatable, Sendable {
    public var pid: pid_t
    public var name: String
}

/// Discovers the running Clash/Mihomo core PID and attaches a kqueue `EVFILT_PROC` exit monitor
/// for sub-second detection even when the core process runs as root.
public final class CoreProcessMonitor: @unchecked Sendable {
    public static let knownCoreNames: Set<String> = [
        "FlClashCore",
        "verge-mihomo",
        "verge-mihomo-alpha",
        "mihomo",
        "clash-meta",
        "clash.meta"
    ]

    private let lock = NSLock()
    private let queue = DispatchQueue(label: "com.routeguard.core-process-monitor", qos: .userInteractive)
    private var monitoredPIDs: [pid_t: DispatchSourceProcess] = [:]
    private var onCoreExit: (@Sendable (CoreProcessInfo) -> Void)?

    public init() {}

    deinit {
        stopAll()
    }

    public func setExitHandler(_ handler: @escaping @Sendable (CoreProcessInfo) -> Void) {
        lock.lock()
        self.onCoreExit = handler
        lock.unlock()
    }

    public func stopAll() {
        lock.lock()
        let sources = Array(monitoredPIDs.values)
        monitoredPIDs.removeAll()
        lock.unlock()
        for source in sources {
            source.cancel()
        }
    }

    /// Scans for running Clash/Mihomo core processes and attaches exit monitors to any new PIDs.
    @discardableResult
    public func refreshMonitors() -> [CoreProcessInfo] {
        let found = Self.discoverCoreProcesses()

        lock.lock()
        let foundPIDSet = Set(found.map(\.pid))
        // Cancel monitors for PIDs no longer present
        for (pid, source) in monitoredPIDs where !foundPIDSet.contains(pid) {
            source.cancel()
            monitoredPIDs.removeValue(forKey: pid)
        }

        for info in found where monitoredPIDs[info.pid] == nil {
            let source = DispatchSource.makeProcessSource(identifier: info.pid, eventMask: .exit, queue: queue)
            source.setEventHandler { [weak self] in
                guard let self else { return }
                self.lock.lock()
                let handler = self.onCoreExit
                self.monitoredPIDs.removeValue(forKey: info.pid)
                self.lock.unlock()
                source.cancel()
                handler?(info)
            }
            monitoredPIDs[info.pid] = source
            source.resume()
        }
        lock.unlock()

        return found
    }

    public func currentMonitoredPIDs() -> [pid_t] {
        lock.lock()
        defer { lock.unlock() }
        return Array(monitoredPIDs.keys).sorted()
    }

    public static func isEmbeddedGuardianMihomoPath(_ path: String) -> Bool {
        let normalized = ManagedApp.normalizePath(path)
        guard !normalized.isEmpty else { return false }
        if normalized == GuardianConstants.embeddedMihomoPath {
            return true
        }
        return normalized.hasSuffix("/RouteGuard/embedded/mihomo")
            || normalized.hasSuffix("/RouteGuard.app/Contents/Helpers/mihomo")
    }

    public static func discoverCoreProcesses() -> [CoreProcessInfo] {
        var results: [CoreProcessInfo] = []
        var seen = Set<pid_t>()

        // Primary: /bin/ps with args works cleanly even when core processes run as root.
        let psTask = Process()
        psTask.executableURL = URL(fileURLWithPath: "/bin/ps")
        psTask.arguments = ["-axo", "pid=,args="]
        let pipe = Pipe()
        psTask.standardOutput = pipe
        psTask.standardError = FileHandle.nullDevice

        if (try? psTask.run()) != nil {
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            psTask.waitUntilExit()
            if let text = String(data: data, encoding: .utf8) {
                for rawLine in text.split(separator: "\n") {
                    let line = rawLine.trimmingCharacters(in: .whitespaces)
                    guard !line.isEmpty else { continue }
                    let parts = line.split(maxSplits: 1, whereSeparator: { $0 == " " || $0 == "\t" })
                    guard parts.count == 2, let pid = pid_t(parts[0]) else { continue }
                    let cmdArgs = String(parts[1]).trimmingCharacters(in: .whitespaces)
                    if cmdArgs.contains("routeguard-guardian")
                        || cmdArgs.contains(GuardianConstants.embeddedMihomoPath)
                        || cmdArgs.contains("/RouteGuard/embedded/mihomo")
                        || cmdArgs.contains("/RouteGuard.app/Contents/Helpers/mihomo") {
                        continue
                    }

                    let execPath: String = {
                        if let flagRange = cmdArgs.range(of: " -") {
                            return String(cmdArgs[..<flagRange.lowerBound]).trimmingCharacters(in: .whitespaces)
                        }
                        return cmdArgs
                    }()
                    let baseName = URL(fileURLWithPath: execPath).lastPathComponent
                    let firstTokenName = cmdArgs
                        .split(maxSplits: 1, whereSeparator: { $0 == " " || $0 == "\t" })
                        .first
                        .map { URL(fileURLWithPath: String($0)).lastPathComponent } ?? ""
                    let resolvedName: String? = knownCoreNames.contains(baseName)
                        ? baseName
                        : (knownCoreNames.contains(firstTokenName) ? firstTokenName : nil)

                    if let resolvedName {
                        if isEmbeddedGuardianMihomoPath(execPath) {
                            continue
                        }
                        if resolvedName == "mihomo",
                           let fullPath = ProcessController.listProcessPath(for: pid),
                           isEmbeddedGuardianMihomoPath(fullPath) {
                            continue
                        }
                        if seen.insert(pid).inserted {
                            results.append(CoreProcessInfo(pid: pid, name: resolvedName))
                        }
                    }
                }
            }
        }

        // Secondary: proc_listallpids + proc_pidpath
        for (pid, path) in ProcessController.listProcessPaths() {
            if isEmbeddedGuardianMihomoPath(path) {
                continue
            }
            let baseName = URL(fileURLWithPath: path).lastPathComponent
            if knownCoreNames.contains(baseName), seen.insert(pid).inserted {
                results.append(CoreProcessInfo(pid: pid, name: baseName))
            }
        }

        return results
    }
}
