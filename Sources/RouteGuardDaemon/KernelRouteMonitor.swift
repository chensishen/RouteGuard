import Darwin
import Foundation

/// Listens directly on macOS kernel `PF_ROUTE` socket so TUN teardown/creation events
/// wake the daemon in < 1 millisecond without polling delay.
final class KernelRouteMonitor: @unchecked Sendable {
    private let lock = NSLock()
    private var sockFD: Int32 = -1
    private var running = false
    private let onEvent: @Sendable () -> Void

    init(onEvent: @escaping @Sendable () -> Void) {
        self.onEvent = onEvent
    }

    func start() {
        lock.lock()
        guard !running else {
            lock.unlock()
            return
        }
        let fd = Darwin.socket(PF_ROUTE, SOCK_RAW, 0)
        guard fd >= 0 else {
            lock.unlock()
            return
        }
        self.sockFD = fd
        self.running = true
        lock.unlock()

        let thread = Thread { [weak self] in
            self?.readLoop(fd: fd)
        }
        thread.name = "com.routeguard.pf-route-monitor"
        thread.qualityOfService = .userInteractive
        thread.start()
    }

    func stop() {
        lock.lock()
        running = false
        let fd = sockFD
        sockFD = -1
        lock.unlock()

        if fd >= 0 {
            _ = Darwin.shutdown(fd, SHUT_RDWR)
            Darwin.close(fd)
        }
    }

    private func readLoop(fd: Int32) {
        var buffer = [UInt8](repeating: 0, count: 8192)
        while true {
            let n = Darwin.read(fd, &buffer, buffer.count)
            if n <= 0 {
                lock.lock()
                let stillRunning = running
                lock.unlock()
                if !stillRunning {
                    break
                }
                if errno == EINTR {
                    continue
                }
                break
            }
            // rt_msghdr layout on Darwin: u_short rtm_msglen (0..1), u_char rtm_version (2), u_char rtm_type (3)
            guard n >= 4 else { continue }
            let msgType = Int32(buffer[3])
            switch msgType {
            case RTM_ADD, RTM_DELETE, RTM_CHANGE, RTM_NEWADDR, RTM_DELADDR, RTM_IFINFO:
                onEvent()
            default:
                break
            }
        }
    }
}
