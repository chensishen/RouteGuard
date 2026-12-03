import Darwin
import Foundation
import RouteGuardCore

/// Local Unix domain socket IPC server (`/var/run/routeguard-daemon.sock`) restricted to the invoking user (0600)
/// or `root:admin` (0660) when launched directly as root, with `getpeereid` peer authentication.
final class UnixIPCServer: @unchecked Sendable {
    private let socketPath: String
    private let allowedUID: uid_t
    private let allowedGID: gid_t
    private let handler: @Sendable (GuardianIPCRequest) async -> GuardianIPCResponse
    private let lock = NSLock()
    private var listenFD: Int32 = -1
    private var boundSocketInode: UInt64?
    private var running = false

    init(
        socketPath: String = GuardianConstants.socketPath,
        allowedUID: uid_t = 0,
        allowedGID: gid_t = 0,
        handler: @escaping @Sendable (GuardianIPCRequest) async -> GuardianIPCResponse
    ) {
        self.socketPath = socketPath
        self.allowedUID = allowedUID
        self.allowedGID = allowedGID
        self.handler = handler
    }

    func start() throws {
        lock.lock()
        defer { lock.unlock() }
        guard !running else { return }

        var existingStat = stat()
        if lstat(socketPath, &existingStat) == 0 {
            guard (existingStat.st_mode & S_IFMT) == S_IFSOCK else {
                throw GuardianIPCError.connectFailed(EEXIST)
            }
            Darwin.unlink(socketPath)
        }

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw GuardianIPCError.socketCreateFailed(errno)
        }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(socketPath.utf8CString)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
        guard pathBytes.count <= maxLen else {
            Darwin.close(fd)
            throw GuardianIPCError.connectFailed(ENAMETOOLONG)
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { rawBuf in
            for (idx, byte) in pathBytes.enumerated() {
                rawBuf[idx] = UInt8(bitPattern: byte)
            }
        }

        let bindRes = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bindRes == 0 else {
            let err = errno
            Darwin.close(fd)
            throw GuardianIPCError.connectFailed(err)
        }

        var boundStat = stat()
        if lstat(socketPath, &boundStat) == 0 && (boundStat.st_mode & S_IFMT) == S_IFSOCK {
            boundSocketInode = boundStat.st_ino
        } else {
            boundSocketInode = nil
        }

        if allowedUID != 0 {
            _ = Darwin.chown(socketPath, allowedUID, allowedGID)
            _ = Darwin.chmod(socketPath, 0o600)
        } else if let adminGroup = getgrnam("admin") {
            _ = Darwin.chown(socketPath, 0, adminGroup.pointee.gr_gid)
            _ = Darwin.chmod(socketPath, 0o660)
        } else {
            _ = Darwin.chmod(socketPath, 0o600)
        }

        guard Darwin.listen(fd, 16) == 0 else {
            let err = errno
            Darwin.close(fd)
            throw GuardianIPCError.connectFailed(err)
        }

        self.listenFD = fd
        self.running = true

        let thread = Thread { [weak self] in
            self?.acceptLoop(listenFD: fd)
        }
        thread.name = "com.routeguard.ipc-server"
        thread.start()
    }

    func stop() {
        lock.lock()
        running = false
        let fd = listenFD
        let expectedInode = boundSocketInode
        listenFD = -1
        boundSocketInode = nil
        lock.unlock()

        if fd >= 0 {
            _ = Darwin.shutdown(fd, SHUT_RDWR)
            Darwin.close(fd)
        }
        if let expectedInode {
            var currentStat = stat()
            if lstat(socketPath, &currentStat) == 0,
               (currentStat.st_mode & S_IFMT) == S_IFSOCK,
               currentStat.st_ino == expectedInode {
                Darwin.unlink(socketPath)
            }
        }
    }

    private func acceptLoop(listenFD: Int32) {
        while true {
            var clientAddr = sockaddr_un()
            var clientLen = socklen_t(MemoryLayout<sockaddr_un>.size)
            let clientFD = withUnsafeMutablePointer(to: &clientAddr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    Darwin.accept(listenFD, sockPtr, &clientLen)
                }
            }
            if clientFD < 0 {
                lock.lock()
                let stillRunning = running
                lock.unlock()
                if !stillRunning { break }
                if errno == EINTR { continue }
                Thread.sleep(forTimeInterval: 0.05)
                continue
            }

            let reqHandler = self.handler
            let permittedUID = self.allowedUID
            Task.detached(priority: .userInitiated) {
                await Self.handleClient(fd: clientFD, allowedUID: permittedUID, handler: reqHandler)
            }
        }
    }

    private static func isPeerAuthorized(fd: Int32, allowedUID: uid_t) -> Bool {
        var peerUID: uid_t = 0
        var peerGID: gid_t = 0
        guard Darwin.getpeereid(fd, &peerUID, &peerGID) == 0 else {
            return false
        }
        if peerUID == 0 {
            return true
        }
        if allowedUID != 0 {
            return peerUID == allowedUID
        }
        guard let adminGroup = getgrnam("admin") else {
            return false
        }
        if peerGID == adminGroup.pointee.gr_gid {
            return true
        }
        if let pw = getpwuid(peerUID), let pwName = pw.pointee.pw_name {
            let userName = String(cString: pwName)
            var idx = 0
            if let members = adminGroup.pointee.gr_mem {
                while let memberPtr = members[idx] {
                    if String(cString: memberPtr) == userName {
                        return true
                    }
                    idx += 1
                }
            }
        }
        return false
    }

    private static func handleClient(
        fd: Int32,
        allowedUID: uid_t,
        handler: @Sendable (GuardianIPCRequest) async -> GuardianIPCResponse
    ) async {
        defer { Darwin.close(fd) }

        guard isPeerAuthorized(fd: fd, allowedUID: allowedUID) else {
            return
        }

        var timeout = timeval(tv_sec: 3, tv_usec: 0)
        _ = withUnsafePointer(to: &timeout) { ptr in
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, ptr, socklen_t(MemoryLayout<timeval>.size))
        }
        _ = withUnsafePointer(to: &timeout) { ptr in
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, ptr, socklen_t(MemoryLayout<timeval>.size))
        }

        var data = Data()
        var buf = [UInt8](repeating: 0, count: 4096)
        var sizeExceeded = false
        while true {
            let n = Darwin.read(fd, &buf, buf.count)
            if n < 0 && errno == EINTR {
                continue
            }
            if n > 0 {
                data.append(buf, count: n)
                if data.count > 1_048_576 {
                    sizeExceeded = true
                    break
                }
                if data.contains(0x0A) {
                    break
                }
            } else {
                break
            }
        }

        let response: GuardianIPCResponse
        if sizeExceeded {
            response = GuardianIPCResponse(ok: false, status: nil, error: "请求体积超限")
        } else {
            do {
                let decoder = JSONDecoder()
                decoder.dateDecodingStrategy = .iso8601
                let req = try decoder.decode(GuardianIPCRequest.self, from: data)
                response = await handler(req)
            } catch {
                response = GuardianIPCResponse(ok: false, status: nil, error: "请求解析失败: \(error.localizedDescription)")
            }
        }

        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        if var encoded = try? encoder.encode(response) {
            encoded.append(0x0A)
            encoded.withUnsafeBytes { rawBuf in
                guard let base = rawBuf.baseAddress else { return }
                var sent = 0
                while sent < encoded.count {
                    let w = Darwin.write(fd, base.advanced(by: sent), encoded.count - sent)
                    if w < 0 && errno == EINTR {
                        continue
                    }
                    if w <= 0 { break }
                    sent += w
                }
            }
        }
    }
}
