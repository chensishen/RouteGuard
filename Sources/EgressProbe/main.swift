import Foundation
import Darwin

private struct ProbeOutput: Codable {
    var ip: String?
    var provider: String?
    var latencyMs: Int
    var error: String?
    var checkedAt: Date
}

private func isValidIPAddress(_ candidate: String) -> Bool {
    var ipv4 = in_addr()
    if inet_pton(AF_INET, candidate, &ipv4) == 1 {
        return true
    }
    var ipv6 = in6_addr()
    if inet_pton(AF_INET6, candidate, &ipv6) == 1 {
        return true
    }
    return false
}

@main
struct EgressProbeMain {
    static func main() async {
        let providers: [(name: String, url: String)] = [
            ("ipify", "https://api.ipify.org"),
            ("ifconfig.me", "https://ifconfig.me/ip"),
            ("icanhazip", "https://icanhazip.com")
        ]

        let cfg = URLSessionConfiguration.ephemeral
        // Disable system HTTP/SOCKS proxies so traffic goes directly through TUN + Clash PROCESS-PATH-REGEX rule
        cfg.connectionProxyDictionary = [:]
        cfg.timeoutIntervalForRequest = 8
        cfg.timeoutIntervalForResource = 10
        let session = URLSession(configuration: cfg)

        let started = Date()
        var errors: [String] = []

        for provider in providers {
            guard let url = URL(string: provider.url) else { continue }
            var request = URLRequest(url: url)
            request.setValue("curl/8.0", forHTTPHeaderField: "User-Agent")
            request.cachePolicy = .reloadIgnoringLocalCacheData

            do {
                let (data, response) = try await session.data(for: request)
                guard let http = response as? HTTPURLResponse, (200...299).contains(http.statusCode) else {
                    let code = (response as? HTTPURLResponse)?.statusCode ?? -1
                    errors.append("\(provider.name): HTTP \(code)")
                    continue
                }
                let raw = String(decoding: data, as: UTF8.self)
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                if isValidIPAddress(raw) {
                    let latency = Int(Date().timeIntervalSince(started) * 1000)
                    emit(ProbeOutput(ip: raw, provider: provider.name, latencyMs: latency, error: nil, checkedAt: Date()))
                    return
                } else {
                    errors.append("\(provider.name): invalid IP '\(raw)'")
                }
            } catch {
                errors.append("\(provider.name): \(error.localizedDescription)")
            }
        }

        let latency = Int(Date().timeIntervalSince(started) * 1000)
        emit(ProbeOutput(
            ip: nil,
            provider: nil,
            latencyMs: latency,
            error: errors.isEmpty ? "All egress probe providers failed" : errors.joined(separator: "; "),
            checkedAt: Date()
        ))
    }

    private static func emit(_ output: ProbeOutput) {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        if let data = try? encoder.encode(output), let json = String(data: data, encoding: .utf8) {
            print(json)
        } else {
            print("{\"ip\":null,\"latencyMs\":0,\"error\":\"encoding_failed\"}")
        }
    }
}
