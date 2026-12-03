import Foundation

public enum AppPathMatcher {
    /// Matches a running process executable path against managed apps and their extra paths.
    /// Longest prefix wins so nested or similarly named paths resolve deterministically.
    public static func match(processPath: String, apps: [ManagedApp]) -> ManagedApp? {
        let normalizedProcess = ManagedApp.normalizePath(processPath)
        guard !normalizedProcess.isEmpty else { return nil }

        var bestApp: ManagedApp?
        var bestLength = -1

        for app in apps {
            var candidates: [String] = []
            if !app.bundlePath.isEmpty {
                candidates.append(app.bundlePath)
            }
            candidates.append(contentsOf: app.extraPaths)

            for rawCandidate in candidates {
                let candidate = ManagedApp.normalizePath(rawCandidate)
                guard !candidate.isEmpty else { continue }
                if matches(processPath: normalizedProcess, candidatePath: candidate), candidate.count > bestLength {
                    bestLength = candidate.count
                    bestApp = app
                }
            }
        }

        return bestApp
    }

    public static func matches(processPath: String, app: ManagedApp) -> Bool {
        let normalizedProcess = ManagedApp.normalizePath(processPath)
        guard !normalizedProcess.isEmpty else { return false }

        if !app.bundlePath.isEmpty && matches(processPath: normalizedProcess, candidatePath: app.bundlePath) {
            return true
        }
        for extra in app.extraPaths where !extra.isEmpty {
            if matches(processPath: normalizedProcess, candidatePath: extra) {
                return true
            }
        }
        return false
    }

    public static func matches(processPath normalizedProcess: String, candidatePath: String) -> Bool {
        let candidate = ManagedApp.normalizePath(candidatePath)
        guard !candidate.isEmpty else { return false }
        if normalizedProcess == candidate {
            return true
        }
        let prefix = candidate.hasSuffix("/") ? candidate : "\(candidate)/"
        return normalizedProcess.hasPrefix(prefix)
    }
}
