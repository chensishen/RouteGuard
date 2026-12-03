import Darwin
import Foundation
import RouteGuardCore

// Restrict default file permissions created by the root daemon to owner-only.
umask(0o077)

// Ignore default termination signal handlers so DispatchSource can shut down cleanly and remove routes.
signal(SIGTERM, SIG_IGN)
signal(SIGINT, SIG_IGN)
signal(SIGPIPE, SIG_IGN)

// Capture invoking user BEFORE promoting real UID/GID to root so IPC and parent PID validation
// stay locked to the launching user.
let invokingUID = getuid()
let invokingGID = getgid()

// When launched via setuid-root (04750 root:admin) as an embedded helper of RouteGuard.app,
// promote real UID/GID to 0 so child Mihomo and /sbin/route inherit full root privileges.
if geteuid() == 0 && invokingUID != 0 {
    _ = setgid(0)
    _ = setuid(0)
}

func validateParentPID(_ candidate: pid_t?, invokingUID: uid_t, isEmbedded: Bool) -> pid_t? {
    if let candidate, candidate > 1 {
        if invokingUID == 0 {
            return candidate
        }
        var bsdInfo = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.stride)
        let res = proc_pidinfo(candidate, PROC_PIDTBSDINFO, 0, &bsdInfo, size)
        if res == size && bsdInfo.pbi_uid == invokingUID {
            return candidate
        }
    }
    if isEmbedded {
        let ppid = getppid()
        return ppid > 1 ? ppid : nil
    }
    return nil
}

// Parse optional `--parent-pid <pid>` so the embedded helper automatically exits & cleans routes
// if RouteGuard.app quits or crashes unexpectedly.
let args = CommandLine.arguments
let isEmbedded = args.contains("--embedded")
let requestedParentPID: pid_t? = {
    if let idx = args.firstIndex(of: "--parent-pid"), idx + 1 < args.count {
        return pid_t(args[idx + 1])
    }
    return nil
}()
let parentPID = validateParentPID(requestedParentPID, invokingUID: invokingUID, isEmbedded: isEmbedded)

// Strictly resolve the installed root-owned Mihomo binary inside the non-writable embedded helper directory.
// Never trust CommandLine.arguments[0] under setuid-root.
func resolveTrustedMihomoPath() -> String? {
    var dirStat = stat()
    guard lstat(GuardianConstants.embeddedHelperDir, &dirStat) == 0,
          (dirStat.st_mode & S_IFMT) == S_IFDIR,
          dirStat.st_uid == 0,
          (dirStat.st_mode & 0o022) == 0 else {
        return nil
    }

    let path = GuardianConstants.embeddedMihomoPath
    var st = stat()
    guard lstat(path, &st) == 0 else { return nil }
    let isRegular = (st.st_mode & S_IFMT) == S_IFREG
    let isRootOwned = st.st_uid == 0
    let notWritableByNonRoot = (st.st_mode & 0o022) == 0
    let isExecutable = (st.st_mode & 0o111) != 0
    if isRegular && isRootOwned && notWritableByNonRoot && isExecutable {
        return path
    }
    return nil
}

// Redirect stderr (daemon logs + child Mihomo stdout/stderr) to /Library/Logs/RouteGuardDaemon.log when root,
// refusing symlinks via O_NOFOLLOW.
if geteuid() == 0 {
    let logFD = open(GuardianConstants.logFilePath, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0o640)
    if logFD >= 0 {
        var logStat = stat()
        if fstat(logFD, &logStat) == 0 && (logStat.st_mode & S_IFMT) == S_IFREG && logStat.st_uid == 0 {
            if let adminGroup = getgrnam("admin") {
                _ = fchown(logFD, 0, adminGroup.pointee.gr_gid)
            }
            _ = fchmod(logFD, 0o640)
            _ = dup2(logFD, STDERR_FILENO)
        }
        close(logFD)
    }
}

func acquireSingleInstanceLock() -> Int32? {
    var dirStat = stat()
    if lstat(GuardianConstants.runtimeDir, &dirStat) == 0 && (dirStat.st_mode & S_IFMT) == S_IFLNK {
        Darwin.unlink(GuardianConstants.runtimeDir)
    }
    try? FileManager.default.createDirectory(atPath: GuardianConstants.runtimeDir, withIntermediateDirectories: true)
    _ = Darwin.chown(GuardianConstants.runtimeDir, 0, 0)
    _ = Darwin.chmod(GuardianConstants.runtimeDir, 0o700)

    let lockPath = "\(GuardianConstants.runtimeDir)/daemon.lock"
    var existingStat = stat()
    if lstat(lockPath, &existingStat) == 0 && (existingStat.st_mode & S_IFMT) == S_IFLNK {
        Darwin.unlink(lockPath)
    }
    let lockFD = open(lockPath, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
    guard lockFD >= 0 else { return nil }

    var acquired = (flock(lockFD, LOCK_EX | LOCK_NB) == 0)
    if !acquired && (errno == EWOULDBLOCK || errno == EAGAIN) {
        var pidBuf = [UInt8](repeating: 0, count: 32)
        let n = pread(lockFD, &pidBuf, pidBuf.count - 1, 0)
        let oldPID: pid_t? = (n > 0)
            ? pid_t(String(decoding: pidBuf[0..<n], as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines))
            : nil
        let selfPID = getpid()
        if let oldPID, oldPID > 1, oldPID != selfPID {
            _ = Darwin.kill(oldPID, SIGTERM)
        }
        let termDeadline = Date().addingTimeInterval(3.0)
        while !acquired && Date() < termDeadline {
            Thread.sleep(forTimeInterval: 0.05)
            acquired = (flock(lockFD, LOCK_EX | LOCK_NB) == 0)
        }
        if !acquired, let oldPID, oldPID > 1, oldPID != selfPID, Darwin.kill(oldPID, 0) == 0 {
            _ = Darwin.kill(oldPID, SIGKILL)
            let killDeadline = Date().addingTimeInterval(1.0)
            while !acquired && Date() < killDeadline {
                Thread.sleep(forTimeInterval: 0.05)
                acquired = (flock(lockFD, LOCK_EX | LOCK_NB) == 0)
            }
        }
    }

    guard acquired else {
        close(lockFD)
        return nil
    }
    _ = fchmod(lockFD, 0o600)
    _ = lseek(lockFD, 0, SEEK_SET)
    _ = ftruncate(lockFD, 0)
    let pidText = "\(getpid())\n"
    _ = pidText.withCString { ptr in
        Darwin.write(lockFD, ptr, strlen(ptr))
    }
    return lockFD
}

let daemonLockFD = acquireSingleInstanceLock()
guard daemonLockFD != nil else {
    fputs("Failed to acquire RouteGuardDaemon lock; exiting.\n", stderr)
    exit(1)
}

func terminateStaleGuardianProcesses() {
    let selfPID = getpid()
    let targetPaths: Set<String> = [
        ManagedApp.normalizePath(GuardianConstants.embeddedDaemonPath),
        ManagedApp.normalizePath(GuardianConstants.embeddedMihomoPath)
    ]
    let stalePIDs: [pid_t] = ProcessController.listProcessPaths().compactMap { entry in
        guard entry.pid > 1, entry.pid != selfPID else { return nil }
        let normalized = ManagedApp.normalizePath(entry.path)
        return targetPaths.contains(normalized) ? entry.pid : nil
    }
    guard !stalePIDs.isEmpty else { return }

    for pid in stalePIDs {
        _ = Darwin.kill(pid, SIGTERM)
    }
    let deadline = Date().addingTimeInterval(1.5)
    var remaining = stalePIDs
    while !remaining.isEmpty && Date() < deadline {
        Thread.sleep(forTimeInterval: 0.05)
        remaining = remaining.filter { Darwin.kill($0, 0) == 0 }
    }
    for pid in remaining {
        _ = Darwin.kill(pid, SIGKILL)
    }
}

terminateStaleGuardianProcesses()

final class DaemonHolder: @unchecked Sendable {
    private let lock = NSLock()
    private var instance: GuardianDaemon?

    func set(_ daemon: GuardianDaemon) {
        lock.lock()
        instance = daemon
        lock.unlock()
    }

    func get() -> GuardianDaemon? {
        lock.lock()
        defer { lock.unlock() }
        return instance
    }
}

let shutdownSemaphore = DispatchSemaphore(value: 0)
let daemonHolder = DaemonHolder()

let handleShutdownSignal: @Sendable () -> Void = {
    Task.detached(priority: .userInitiated) {
        if let daemon = daemonHolder.get() {
            await daemon.shutdown()
        }
        shutdownSemaphore.signal()
    }
}

let daemon = GuardianDaemon(
    mihomoBinaryPath: resolveTrustedMihomoPath(),
    invokingUID: invokingUID,
    invokingGID: invokingGID,
    onShutdownRequested: handleShutdownSignal
)
daemonHolder.set(daemon)

let termSource = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .global(qos: .userInitiated))
let intSource = DispatchSource.makeSignalSource(signal: SIGINT, queue: .global(qos: .userInitiated))

termSource.setEventHandler(handler: handleShutdownSignal)
intSource.setEventHandler(handler: handleShutdownSignal)
termSource.resume()
intSource.resume()

var parentExitSource: DispatchSourceProcess?
if let parentPID {
    if kill(parentPID, 0) != 0 {
        exit(0)
    }
    let src = DispatchSource.makeProcessSource(identifier: parentPID, eventMask: .exit, queue: .global(qos: .userInitiated))
    src.setEventHandler(handler: handleShutdownSignal)
    src.resume()
    parentExitSource = src
}

// Must use Task.detached: top-level main.swift runs on MainActor, and shutdownSemaphore.wait()
// blocks the main thread; an inheriting Task {} would deadlock waiting for MainActor.
Task.detached(priority: .userInitiated) {
    await daemon.start()
}

shutdownSemaphore.wait()
_ = parentExitSource
exit(0)
