import Darwin
import Foundation

/// Minimal HTTP/1.1 server over an AF_UNIX socket that answers each request from a scripted
/// handler, standing in for the Mihomo REST controller in tests.
enum MockClashController {
    /// Records the method, path (with query) and UTF-8 body of one request.
    struct Request: Sendable {
        var method: String
        var target: String
        var body: String
    }

    struct Response: Sendable {
        var status: Int
        var body: String

        static func json(_ status: Int, _ json: String) -> Response {
            Response(status: status, body: json)
        }

        static let noContent = Response(status: 204, body: "")
    }

    final class Server: @unchecked Sendable {
        let socketPath: String
        private let lock = NSLock()
        private var handler: @Sendable (Request) async -> Response
        private var received: [Request] = []
        private var listenFD: Int32 = -1
        private var stopped = false

        init(handler: @escaping @Sendable (Request) async -> Response) {
            self.socketPath = "/tmp/rg-mock-\(UUID().uuidString).sock"
            self.handler = handler
        }

        var requests: [Request] {
            lock.lock()
            defer { lock.unlock() }
            return received
        }

        /// Replaces the handler; used to flip the scripted core state mid-test.
        func setHandler(_ newHandler: @escaping @Sendable (Request) async -> Response) {
            lock.lock()
            handler = newHandler
            lock.unlock()
        }

        func start() throws {
            unlink(socketPath)
            let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
            guard fd >= 0 else { throw NSError(domain: "mock", code: Int(errno)) }
            listenFD = fd

            var addr = sockaddr_un()
            addr.sun_family = sa_family_t(AF_UNIX)
            let bytes = Array(socketPath.utf8CString)
            withUnsafeMutableBytes(of: &addr.sun_path) { buf in
                for (idx, byte) in bytes.enumerated() { buf[idx] = UInt8(bitPattern: byte) }
            }
            let bound = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
                }
            }
            guard bound == 0, Darwin.listen(fd, 16) == 0 else {
                Darwin.close(fd)
                throw NSError(domain: "mock", code: Int(errno))
            }

            let path = socketPath
            Thread.detachNewThread { [weak self] in
                self?.acceptLoop(listenFD: fd, socketPath: path)
            }
        }

        func stop() {
            lock.lock()
            if stopped {
                lock.unlock()
                return
            }
            stopped = true
            lock.unlock()
            if listenFD >= 0 {
                _ = Darwin.shutdown(listenFD, SHUT_RDWR)
                Darwin.close(listenFD)
                listenFD = -1
            }
            // Wake a blocking accept() so the loop thread exits.
            let wake = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
            if wake >= 0 {
                var addr = sockaddr_un()
                addr.sun_family = sa_family_t(AF_UNIX)
                let bytes = Array(socketPath.utf8CString)
                withUnsafeMutableBytes(of: &addr.sun_path) { buf in
                    for (idx, byte) in bytes.enumerated() { buf[idx] = UInt8(bitPattern: byte) }
                }
                _ = withUnsafePointer(to: &addr) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        Darwin.connect(wake, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
                    }
                }
                Darwin.close(wake)
            }
            unlink(socketPath)
        }

        private func acceptLoop(listenFD: Int32, socketPath: String) {
            while true {
                var clientAddr = sockaddr_un()
                var clientLen = socklen_t(MemoryLayout<sockaddr_un>.size)
                let clientFD = withUnsafeMutablePointer(to: &clientAddr) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                        Darwin.accept(listenFD, sockPtr, &clientLen)
                    }
                }
                if clientFD < 0 { break }
                lock.lock()
                let isStopped = stopped
                let current = handler
                lock.unlock()
                if isStopped {
                    Darwin.close(clientFD)
                    break
                }
                serve(clientFD: clientFD, handler: current)
            }
        }

        private func serve(clientFD: Int32, handler: @escaping @Sendable (Request) async -> Response) {
            defer { Darwin.close(clientFD) }
            var raw = Data()
            var buf = [UInt8](repeating: 0, count: 65536)
            var contentLength = 0
            var headerEnd: Range<Data.Index>?

            while true {
                let n = Darwin.read(clientFD, &buf, buf.count)
                if n <= 0 { break }
                raw.append(buf, count: n)
                if headerEnd == nil, let range = raw.range(of: Data("\r\n\r\n".utf8)) {
                    headerEnd = range
                    let head = String(decoding: raw[..<range.lowerBound], as: UTF8.self)
                    for line in head.components(separatedBy: "\r\n") {
                        let parts = line.split(separator: ":", maxSplits: 1)
                        if parts.count == 2, parts[0].lowercased() == "content-length" {
                            contentLength = Int(parts[1].trimmingCharacters(in: .whitespaces)) ?? 0
                        }
                    }
                }
                if let range = headerEnd, raw.count - range.upperBound >= contentLength { break }
            }
            guard let range = headerEnd else { return }

            let head = String(decoding: raw[..<range.lowerBound], as: UTF8.self)
            let requestLine = head.components(separatedBy: "\r\n").first ?? ""
            let parts = requestLine.split(separator: " ")
            guard parts.count >= 2 else { return }
            let request = Request(
                method: String(parts[0]),
                target: String(parts[1]),
                body: String(decoding: raw[range.upperBound...], as: UTF8.self)
            )
            lock.lock()
            received.append(request)
            lock.unlock()

            let semaphore = DispatchSemaphore(value: 0)
            let box = ResponseBox()
            Task.detached {
                let response = await handler(request)
                box.set(response)
                semaphore.signal()
            }
            semaphore.wait()

            let response = box.response ?? Response(status: 500, body: "")
            let bodyData = Data(response.body.utf8)
            var headLines = ["HTTP/1.1 \(response.status) Status"]
            if !bodyData.isEmpty {
                headLines.append("Content-Type: application/json")
                headLines.append("Content-Length: \(bodyData.count)")
            }
            headLines.append("Connection: close")
            var out = Data((headLines.joined(separator: "\r\n") + "\r\n\r\n").utf8)
            out.append(bodyData)
            out.withUnsafeBytes { pointer in
                guard let base = pointer.baseAddress else { return }
                var sent = 0
                while sent < out.count {
                    let n = Darwin.write(clientFD, base.advanced(by: sent), out.count - sent)
                    if n <= 0 { break }
                    sent += n
                }
            }
        }
    }

    private final class ResponseBox: @unchecked Sendable {
        private let lock = NSLock()
        private var stored: Response?
        var response: Response? {
            lock.lock()
            defer { lock.unlock() }
            return stored
        }
        func set(_ response: Response) {
            lock.lock()
            stored = response
            lock.unlock()
        }
    }

    /// Scripted responses for a healthy core: Rule mode, TUN on, managed rules placed on top.
    static func healthyConfigJSON(tunEnabled: Bool = true, mode: String = "rule") -> String {
        #"{"mode":"\#(mode)","ipv6":false,"find-process-mode":"always","tun":{"enable":\#(tunEnabled),"device":"utun9","inet4-address":["198.18.0.1/30"]}}"#
    }

    static let managedRuleJSON = #"{"rules":[{"index":0,"type":"IPCIDR","payload":"203.0.113.10/32","proxy":"DIRECT"},{"index":1,"type":"RuleSet","payload":"managed-apps-block","proxy":"REJECT"},{"index":2,"type":"RuleSet","payload":"managed-apps","proxy":"US-Oregon-WG"}]}"#
    static let managedProviderJSON = #"{"providers":{"managed-apps":{"name":"managed-apps","behavior":"Classical","vehicleType":"Inline","ruleCount":4},"managed-apps-block":{"name":"managed-apps-block","behavior":"Classical","vehicleType":"Inline","ruleCount":0}}}"#
    static let managedProxyJSON = #"{"proxies":{"US-Oregon-WG":{"name":"US-Oregon-WG","type":"WireGuard"}}}"#
    static let emptyConnectionsJSON = #"{"downloadTotal":0,"uploadTotal":0,"connections":[]}"#
}
