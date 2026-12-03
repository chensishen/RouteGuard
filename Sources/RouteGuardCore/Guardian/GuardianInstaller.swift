import Darwin
import Foundation

public enum GuardianInstallError: Error, LocalizedError, Sendable {
    case daemonBinaryNotFound
    case mihomoBinaryNotFound
    case authorizationFailed(String)

    public var errorDescription: String? {
        switch self {
        case .daemonBinaryNotFound:
            return "未在应用包内找到内置 RouteGuardDaemon，请先重新构建 RouteGuard.app"
        case .mihomoBinaryNotFound:
            return "未在应用包内找到内置 Mihomo 内核，请先重新构建 RouteGuard.app"
        case .authorizationFailed(let detail):
            return "管理员授权失败: \(detail)"
        }
    }
}

/// Manages the built-in Guardian engine bundled directly inside `RouteGuard.app/Contents/Helpers/`.
///
/// Mirrors FlClash's model: no LaunchDaemon installation required.
/// A single one-time macOS administrator authorization grants `root:admin 04750` (setuid)
/// on the bundled helper and `root:admin 0750` on the bundled `mihomo`, after which
/// `RouteGuard.app` launches and terminates its built-in Guardian child process automatically.
public enum GuardianInstaller {
    private struct StatPairKey: Hashable {
        let srcDev: dev_t
        let srcIno: UInt64
        let srcSize: off_t
        let srcMtimeSec: Int
        let srcMtimeNsec: Int
        let dstDev: dev_t
        let dstIno: UInt64
        let dstSize: off_t
        let dstMtimeSec: Int
        let dstMtimeNsec: Int
    }

    private static let cacheLock = NSLock()
    private nonisolated(unsafe) static var verifiedPairCache: [StatPairKey: Bool] = [:]

    private static func clearVerificationCache() {
        cacheLock.lock()
        verifiedPairCache.removeAll()
        cacheLock.unlock()
    }

    private static func filesMatchCached(srcPath: String, dstPath: String) -> Bool {
        var srcSt = stat()
        var dstSt = stat()
        guard lstat(srcPath, &srcSt) == 0,
              lstat(dstPath, &dstSt) == 0,
              (srcSt.st_mode & S_IFMT) == S_IFREG,
              (dstSt.st_mode & S_IFMT) == S_IFREG,
              srcSt.st_size == dstSt.st_size else {
            return false
        }

        let key = StatPairKey(
            srcDev: srcSt.st_dev,
            srcIno: srcSt.st_ino,
            srcSize: srcSt.st_size,
            srcMtimeSec: srcSt.st_mtimespec.tv_sec,
            srcMtimeNsec: srcSt.st_mtimespec.tv_nsec,
            dstDev: dstSt.st_dev,
            dstIno: dstSt.st_ino,
            dstSize: dstSt.st_size,
            dstMtimeSec: dstSt.st_mtimespec.tv_sec,
            dstMtimeNsec: dstSt.st_mtimespec.tv_nsec
        )

        cacheLock.lock()
        if let cached = verifiedPairCache[key] {
            cacheLock.unlock()
            return cached
        }
        cacheLock.unlock()

        let equal = FileManager.default.contentsEqual(atPath: srcPath, andPath: dstPath)
        cacheLock.lock()
        if verifiedPairCache.count > 32 {
            verifiedPairCache.removeAll()
        }
        verifiedPairCache[key] = equal
        cacheLock.unlock()
        return equal
    }

    public static func locateDaemonExecutable(bundleURL: URL = Bundle.main.bundleURL) -> String? {
        let fm = FileManager.default
        var candidates: [URL] = [
            bundleURL.appendingPathComponent("Contents/Helpers/RouteGuardDaemon"),
            bundleURL.appendingPathComponent("Contents/MacOS/RouteGuardDaemon")
        ]
        if bundleURL.pathExtension != "app" {
            candidates.append(contentsOf: [
                bundleURL.deletingLastPathComponent().appendingPathComponent("RouteGuardDaemon"),
                URL(fileURLWithPath: fm.currentDirectoryPath)
                    .appendingPathComponent(".build/release/RouteGuardDaemon"),
                URL(fileURLWithPath: fm.currentDirectoryPath)
                    .appendingPathComponent(".build/debug/RouteGuardDaemon")
            ])
        }
        for candidate in candidates where fm.isExecutableFile(atPath: candidate.path) {
            return candidate.standardizedFileURL.path
        }
        return nil
    }

    public static func locateBundledMihomoBinary(bundleURL: URL = Bundle.main.bundleURL) -> String? {
        let fm = FileManager.default
        let candidates: [String] = [
            bundleURL.appendingPathComponent("Contents/Helpers/mihomo").path,
            "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo",
            "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo-alpha",
            "/opt/homebrew/bin/mihomo",
            "/usr/local/bin/mihomo"
        ]
        for path in candidates where fm.isExecutableFile(atPath: path) {
            return path
        }
        return nil
    }

    /// Returns `true` when the installed elevated helper (`RouteGuardDaemon` + `mihomo`) exists
    /// with valid root ownership and setuid/executable permissions (regardless of whether the app bundle
    /// was rebuilt/updated since authorization).
    public static func hasRunnableAuthorizedHelper() -> Bool {
        if FileManager.default.fileExists(atPath: GuardianConstants.legacyLaunchDaemonPlistPath) {
            return false
        }
        let helperDir = GuardianConstants.embeddedHelperDir
        var dirStat = stat()
        guard lstat(helperDir, &dirStat) == 0,
              (dirStat.st_mode & S_IFMT) == S_IFDIR,
              dirStat.st_uid == 0,
              (dirStat.st_mode & 0o022) == 0 else {
            return false
        }

        let daemonPath = GuardianConstants.embeddedDaemonPath
        let mihomoPath = GuardianConstants.embeddedMihomoPath

        var daemonStat = stat()
        guard lstat(daemonPath, &daemonStat) == 0,
              (daemonStat.st_mode & S_IFMT) == S_IFREG,
              daemonStat.st_uid == 0,
              (daemonStat.st_mode & S_ISUID) != 0,
              (daemonStat.st_mode & 0o022) == 0 else {
            return false
        }

        var mihomoStat = stat()
        guard lstat(mihomoPath, &mihomoStat) == 0,
              (mihomoStat.st_mode & S_IFMT) == S_IFREG,
              mihomoStat.st_uid == 0,
              (mihomoStat.st_mode & 0o022) == 0,
              (mihomoStat.st_mode & 0o111) != 0 else {
            return false
        }
        return true
    }

    /// Returns `true` when the embedded helper (`RouteGuardDaemon` + `mihomo`) is authorized
    /// with `root:admin 04750` / `0750`, matches the current app bundle binaries,
    /// and no legacy LaunchDaemon plist remains.
    public static func isEmbeddedHelperAuthorized(bundleURL: URL = Bundle.main.bundleURL) -> Bool {
        guard hasRunnableAuthorizedHelper() else {
            return false
        }

        let daemonPath = GuardianConstants.embeddedDaemonPath
        let mihomoPath = GuardianConstants.embeddedMihomoPath

        // Verify the authorized helpers match the bundled binaries so updates/rebuilds refresh cleanly.
        if let bundledDaemon = locateDaemonExecutable(bundleURL: bundleURL) {
            if !filesMatchCached(srcPath: bundledDaemon, dstPath: daemonPath) {
                return false
            }
        }
        let bundledMihomo = bundleURL.appendingPathComponent("Contents/Helpers/mihomo").path
        if FileManager.default.isExecutableFile(atPath: bundledMihomo) {
            if !filesMatchCached(srcPath: bundledMihomo, dstPath: mihomoPath) {
                return false
            }
        }
        return true
    }

    public static func needsHelperUpdate(bundleURL: URL = Bundle.main.bundleURL) -> Bool {
        hasRunnableAuthorizedHelper() && !isEmbeddedHelperAuthorized(bundleURL: bundleURL)
    }

    /// Performs a single one-time macOS administrator authorization to prepare the embedded helper
    /// outside TCC-protected folders (`Documents`/`Desktop`/`Downloads`), with NO LaunchDaemon.
    public static func authorizeEmbeddedHelper(bundleURL: URL = Bundle.main.bundleURL) async throws {
        guard let daemonSrc = locateDaemonExecutable(bundleURL: bundleURL) else {
            throw GuardianInstallError.daemonBinaryNotFound
        }
        guard let mihomoSrc = locateBundledMihomoBinary(bundleURL: bundleURL) else {
            throw GuardianInstallError.mihomoBinaryNotFound
        }

        let stagingDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("routeguard-auth-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: stagingDir, withIntermediateDirectories: true)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: stagingDir.path)
        defer { try? FileManager.default.removeItem(at: stagingDir) }

        // Copy binaries into non-TCC temp staging as the current user BEFORE elevating,
        // because macOS System Policy denies root `chown`/`cp` inside ~/Documents, ~/Desktop, ~/Downloads.
        let stagedDaemon = stagingDir.appendingPathComponent("RouteGuardDaemon")
        let stagedMihomo = stagingDir.appendingPathComponent("mihomo")
        try FileManager.default.copyItem(atPath: daemonSrc, toPath: stagedDaemon.path)
        try FileManager.default.copyItem(atPath: mihomoSrc, toPath: stagedMihomo.path)

        let scriptTmp = stagingDir.appendingPathComponent("authorize.sh")
        let script = """
        #!/bin/bash
        set -euo pipefail
        STAGED_DAEMON=\(shellQuote(stagedDaemon.path))
        STAGED_MIHOMO=\(shellQuote(stagedMihomo.path))
        if [[ ! -f "$STAGED_DAEMON" || -L "$STAGED_DAEMON" || ! -f "$STAGED_MIHOMO" || -L "$STAGED_MIHOMO" ]]; then
          echo "Invalid staged helper binaries" >&2
          exit 1
        fi
        # Clean up any running embedded/orphan Guardian processes & legacy LaunchDaemon before installing
        /bin/launchctl bootout system/\(GuardianConstants.legacyLaunchDaemonLabel) 2>/dev/null || true
        /usr/bin/pkill -TERM -f \(shellQuote(GuardianConstants.embeddedDaemonPath)) 2>/dev/null || true
        /usr/bin/pkill -TERM -f \(shellQuote(GuardianConstants.embeddedMihomoPath)) 2>/dev/null || true
        sleep 0.4
        /usr/bin/pkill -KILL -f \(shellQuote(GuardianConstants.embeddedDaemonPath)) 2>/dev/null || true
        /usr/bin/pkill -KILL -f \(shellQuote(GuardianConstants.embeddedMihomoPath)) 2>/dev/null || true
        rm -f \(shellQuote(GuardianConstants.legacyLaunchDaemonPlistPath))
        rm -f \(shellQuote(GuardianConstants.legacyInstallDir + "/RouteGuardDaemon"))
        rm -f \(shellQuote(GuardianConstants.legacyInstallDir + "/mihomo"))
        rm -f \(shellQuote(GuardianConstants.legacyInstallDir + "/guard-config.json"))
        rm -f \(shellQuote(GuardianConstants.legacyInstallDir + "/guard-mihomo.yaml"))
        rm -f \(shellQuote(GuardianConstants.legacyInstallDir + "/guard-managed-apps.yaml"))
        /usr/bin/install -d -o root -g admin -m 755 \(shellQuote(GuardianConstants.legacyInstallDir))
        /usr/bin/install -d -o root -g admin -m 755 \(shellQuote(GuardianConstants.embeddedHelperDir))
        /usr/bin/install -o root -g admin -m 0750 "$STAGED_MIHOMO" \(shellQuote(GuardianConstants.embeddedMihomoPath))
        /usr/bin/install -o root -g admin -m 04750 "$STAGED_DAEMON" \(shellQuote(GuardianConstants.embeddedDaemonPath))
        """
        try script.write(to: scriptTmp, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: scriptTmp.path)

        clearVerificationCache()
        try await runElevatedShellScript(
            scriptPath: scriptTmp.path,
            prompt: "RouteGuard 需要一次管理员授权，以启用无 VPN 时的应用级断网保护（仅随应用启停，不安装后台开机服务）。"
        )
        clearVerificationCache()
    }

    /// Removes elevated helper binaries and runtime state when the user revokes authorization.
    public static func revokeEmbeddedHelper() async throws {
        let stagingDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("routeguard-revoke-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: stagingDir, withIntermediateDirectories: true)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: stagingDir.path)
        defer { try? FileManager.default.removeItem(at: stagingDir) }

        let scriptTmp = stagingDir.appendingPathComponent("revoke.sh")
        let script = """
        #!/bin/bash
        set -euo pipefail
        /bin/launchctl bootout system/\(GuardianConstants.legacyLaunchDaemonLabel) 2>/dev/null || true
        /usr/bin/pkill -TERM -f \(shellQuote(GuardianConstants.embeddedDaemonPath)) 2>/dev/null || true
        /usr/bin/pkill -TERM -f \(shellQuote(GuardianConstants.embeddedMihomoPath)) 2>/dev/null || true
        sleep 0.4
        /usr/bin/pkill -KILL -f \(shellQuote(GuardianConstants.embeddedDaemonPath)) 2>/dev/null || true
        /usr/bin/pkill -KILL -f \(shellQuote(GuardianConstants.embeddedMihomoPath)) 2>/dev/null || true
        rm -f \(shellQuote(GuardianConstants.legacyLaunchDaemonPlistPath))
        rm -rf \(shellQuote(GuardianConstants.embeddedHelperDir))
        rm -rf \(shellQuote(GuardianConstants.runtimeDir))
        rm -f \(shellQuote(GuardianConstants.socketPath))
        rm -f \(shellQuote(GuardianConstants.logFilePath))
        rmdir \(shellQuote(GuardianConstants.legacyInstallDir)) 2>/dev/null || true
        """
        try script.write(to: scriptTmp, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: scriptTmp.path)

        clearVerificationCache()
        try await runElevatedShellScript(
            scriptPath: scriptTmp.path,
            prompt: "RouteGuard 将移除已授权的内置断网保护组件及相关权限文件。"
        )
        clearVerificationCache()
    }

    private static func runElevatedShellScript(scriptPath: String, prompt: String) async throws {
        try await Task.detached(priority: .userInitiated) {
            let escaped = scriptPath
                .replacingOccurrences(of: "\\", with: "\\\\")
                .replacingOccurrences(of: "\"", with: "\\\"")
            let escapedPrompt = prompt
                .replacingOccurrences(of: "\\", with: "\\\\")
                .replacingOccurrences(of: "\"", with: "\\\"")
            let appleScript = "do shell script \"/bin/bash \\\"\(escaped)\\\"\" with prompt \"\(escapedPrompt)\" with administrator privileges"

            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            proc.arguments = ["-e", appleScript]
            let errPipe = Pipe()
            proc.standardOutput = FileHandle.nullDevice
            proc.standardError = errPipe

            try proc.run()
            let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
            proc.waitUntilExit()

            guard proc.terminationStatus == 0 else {
                let msg = String(decoding: errData, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
                throw GuardianInstallError.authorizationFailed(msg.isEmpty ? "exit \(proc.terminationStatus)" : msg)
            }
        }.value
    }

    private static func shellQuote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }
}

/// Manages the lifecycle of the embedded `RouteGuardDaemon` child process directly inside `RouteGuard.app`.
public final class EmbeddedGuardianController: @unchecked Sendable {
    private let lock = NSLock()
    private var process: Process?

    public init() {}

    public var isRunning: Bool {
        lock.lock()
        defer { lock.unlock() }
        return process?.isRunning == true
    }

    /// Launches the bundled `RouteGuardDaemon` as a child process bound to the current app PID.
    @discardableResult
    public func startIfAuthorized(bundleURL: URL = Bundle.main.bundleURL) -> Bool {
        lock.lock()
        if let proc = process, proc.isRunning {
            lock.unlock()
            return true
        }
        lock.unlock()

        guard GuardianInstaller.hasRunnableAuthorizedHelper() else {
            return false
        }

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: GuardianConstants.embeddedDaemonPath)
        proc.arguments = ["--embedded", "--parent-pid", "\(getpid())"]
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        proc.terminationHandler = { [weak self] _ in
            self?.lock.lock()
            self?.process = nil
            self?.lock.unlock()
        }

        do {
            try proc.run()
            lock.lock()
            self.process = proc
            lock.unlock()
            return true
        } catch {
            return false
        }
    }

    /// Gracefully stops the embedded Guardian helper so all routes and TUN interfaces are cleaned up before app exit.
    public func stop() {
        lock.lock()
        let proc = process
        process = nil
        lock.unlock()

        // Preferred path: authenticated IPC shutdown (works cleanly across uid 501 -> setuid-root boundary).
        let shutdownResp = try? GuardianIPCClient.sendSync(
            GuardianIPCRequest(op: "shutdown"),
            socketPath: GuardianConstants.socketPath
        )
        if shutdownResp?.ok != true {
            // Fallback for older pre-shutdown setuid daemons: pause via sync so override routes & TUN
            // are immediately released and DNS cache flushed.
            _ = try? GuardianIPCClient.sendSync(
                GuardianIPCRequest(op: "sync", config: GuardianConfig(masterEnabled: false)),
                socketPath: GuardianConstants.socketPath
            )
        }

        guard let proc else { return }
        if proc.isRunning {
            proc.terminate()
        }
        let deadline = Date().addingTimeInterval(3.0)
        while proc.isRunning && Date() < deadline {
            Thread.sleep(forTimeInterval: 0.05)
        }
    }
}
