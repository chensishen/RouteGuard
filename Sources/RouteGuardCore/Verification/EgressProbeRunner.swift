import Foundation

public enum EgressProbeRunner {
    public static func locateProbeExecutable(bundleURL: URL = Bundle.main.bundleURL) -> String? {
        let fm = FileManager.default
        let helpersURL = bundleURL
            .appendingPathComponent("Contents/Helpers/EgressProbe", isDirectory: false)
        if fm.isExecutableFile(atPath: helpersURL.path) {
            return helpersURL.standardizedFileURL.path
        }

        let macOSURL = bundleURL
            .appendingPathComponent("Contents/MacOS/EgressProbe", isDirectory: false)
        if fm.isExecutableFile(atPath: macOSURL.path) {
            return macOSURL.standardizedFileURL.path
        }

        // Bundled .app should never search outside its own bundle (prevents picking up developer build artifacts)
        if bundleURL.pathExtension == "app" {
            return nil
        }

        if let execURL = Bundle.main.executableURL {
            let sibling = execURL.deletingLastPathComponent().appendingPathComponent("EgressProbe")
            if fm.isExecutableFile(atPath: sibling.path) {
                return sibling.standardizedFileURL.path
            }
        }

        // Development fallback inside SwiftPM build dir (unbundled CLI / tests only)
        let cwd = URL(fileURLWithPath: fm.currentDirectoryPath)
        for config in ["release", "debug"] {
            let candidate = cwd.appendingPathComponent(".build/\(config)/EgressProbe")
            if fm.isExecutableFile(atPath: candidate.path) {
                return candidate.standardizedFileURL.path
            }
        }
        return nil
    }

    public static func runProbe(executablePath: String? = locateProbeExecutable()) async -> EgressProbeResult {
        guard let executablePath, FileManager.default.isExecutableFile(atPath: executablePath) else {
            return EgressProbeResult(
                ip: nil,
                provider: nil,
                latencyMs: 0,
                error: "未找到 EgressProbe 可执行文件，请先运行打包脚本或 swift build",
                checkedAt: Date()
            )
        }

        return await Task.detached(priority: .userInitiated) {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: executablePath)
            let stdout = Pipe()
            let stderr = Pipe()
            process.standardOutput = stdout
            process.standardError = stderr

            do {
                try process.run()
            } catch {
                return EgressProbeResult(
                    ip: nil,
                    provider: nil,
                    latencyMs: 0,
                    error: "启动 EgressProbe 失败: \(error.localizedDescription)",
                    checkedAt: Date()
                )
            }

            let outData = stdout.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()

            let decoder = JSONDecoder()
            decoder.dateDecodingStrategy = .iso8601
            if let decoded = try? decoder.decode(EgressProbeResult.self, from: outData) {
                return decoded
            }

            let rawOut = String(decoding: outData, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            let errOut = String(decoding: stderr.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
                .trimmingCharacters(in: .whitespacesAndNewlines)
            return EgressProbeResult(
                ip: nil,
                provider: nil,
                latencyMs: 0,
                error: "解析 EgressProbe 输出失败: \(rawOut) \(errOut)".trimmingCharacters(in: .whitespaces),
                checkedAt: Date()
            )
        }.value
    }
}
