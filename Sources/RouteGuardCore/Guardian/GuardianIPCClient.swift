import Darwin
import Foundation

public enum GuardianIPCError: Error, LocalizedError, Sendable {
    case socketCreateFailed(Int32)
    case connectFailed(Int32)
    case sendFailed(Int32)
    case emptyResponse
    case daemonError(String)

    public var errorDescription: String? {
        switch self {
        case .socketCreateFailed(let code):
            return "创建守护通信 socket 失败 (errno \(code))"
        case .connectFailed(let code):
            return "无法连接断网守护服务 (errno \(code))，请确认服务已安装运行"
        case .sendFailed(let code):
            return "向断网守护服务发送指令失败 (errno \(code))"
        case .emptyResponse:
            return "断网守护服务未返回有效响应"
        case .daemonError(let message):
            return "断网守护服务错误: \(message)"
        }
    }
}

public struct GuardianIPCClient: Sendable {
    public let socketPath: String

    public init(socketPath: String = GuardianConstants.socketPath) {
        self.socketPath = socketPath
    }

    public func fetchStatus() async throws -> GuardianStatus {
        let resp = try await send(GuardianIPCRequest(op: "status"))
        guard resp.ok, let status = resp.status else {
            throw GuardianIPCError.daemonError(resp.error ?? "未知错误")
        }
        return status
    }

    public func syncConfig(_ config: GuardianConfig) async throws -> GuardianStatus {
        let resp = try await send(GuardianIPCRequest(op: "sync", config: config))
        guard resp.ok, let status = resp.status else {
            throw GuardianIPCError.daemonError(resp.error ?? "同步配置失败")
        }
        return status
    }

    public func triggerReconcile() async throws -> GuardianStatus {
        let resp = try await send(GuardianIPCRequest(op: "reconcile"))
        guard resp.ok, let status = resp.status else {
            throw GuardianIPCError.daemonError(resp.error ?? "触发对账失败")
        }
        return status
    }

    public func requestShutdown() async throws {
        let resp = try await send(GuardianIPCRequest(op: "shutdown"))
        if !resp.ok {
            throw GuardianIPCError.daemonError(resp.error ?? "停止守护失败")
        }
    }

    public func send(_ request: GuardianIPCRequest) async throws -> GuardianIPCResponse {
        let path = socketPath
        return try await Task.detached(priority: .userInitiated) {
            try Self.sendSync(request, socketPath: path)
        }.value
    }

    public static func sendSync(_ request: GuardianIPCRequest, socketPath: String) throws -> GuardianIPCResponse {
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw GuardianIPCError.socketCreateFailed(errno)
        }
        defer { Darwin.close(fd) }

        // A sync/reconcile can involve route changes and a Mihomo reload; allow more than the old 3s so a
        // busy-but-healthy daemon is not mistaken for a dead one and restarted (which caused 401 storms).
        var timeout = timeval(tv_sec: 10, tv_usec: 0)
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
            throw GuardianIPCError.connectFailed(ENAMETOOLONG)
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
            throw GuardianIPCError.connectFailed(errno)
        }

        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        var payload = try encoder.encode(request)
        payload.append(0x0A) // newline delimiter

        try payload.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            var totalSent = 0
            while totalSent < payload.count {
                let sent = Darwin.write(fd, base.advanced(by: totalSent), payload.count - totalSent)
                if sent < 0 && errno == EINTR {
                    continue
                }
                if sent <= 0 {
                    throw GuardianIPCError.sendFailed(errno)
                }
                totalSent += sent
            }
        }
        _ = Darwin.shutdown(fd, SHUT_WR)

        var responseData = Data()
        var buffer = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = Darwin.read(fd, &buffer, buffer.count)
            if n < 0 && errno == EINTR {
                continue
            }
            if n > 0 {
                responseData.append(buffer, count: n)
                if responseData.count > 1_048_576 {
                    break
                }
            } else {
                break
            }
        }

        guard !responseData.isEmpty else {
            throw GuardianIPCError.emptyResponse
        }

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try decoder.decode(GuardianIPCResponse.self, from: responseData)
    }
}
