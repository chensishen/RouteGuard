import Foundation
import Testing
@testable import RouteGuardCore

@Suite("Clash Verge Persistence Tests")
struct ClashVergePersistenceTests {
    private func makeHome() throws -> URL {
        let home = FileManager.default.temporaryDirectory
            .appendingPathComponent("rg-verge-persist-\(UUID().uuidString)", isDirectory: true)
        let dir = AppSettings.clashVergeSupportDir(homeDirectory: home)
        try FileManager.default.createDirectory(at: dir.appendingPathComponent("profiles"), withIntermediateDirectories: true)
        // Clash Verge's shipped defaults: a template Merge.yaml and an untouched Script.js.
        try "# Profile Enhancement Merge Template for Clash Verge\n\nprofile:\n  store-selected: true\n"
            .write(to: dir.appendingPathComponent("profiles/Merge.yaml"), atomically: true, encoding: .utf8)
        try "// Define main function (script entry)\n\nfunction main(config, profileName) {\n  return config;\n}\n"
            .write(to: dir.appendingPathComponent("profiles/Script.js"), atomically: true, encoding: .utf8)
        try "mode: rule\nrules:\n  - MATCH,PROXY\n"
            .write(to: dir.appendingPathComponent("clash-verge.yaml"), atomically: true, encoding: .utf8)
        return home
    }

    private func makeSettings(home: URL) -> AppSettings {
        var settings = AppSettings()
        settings.accessMode = .vergeController
        settings.masterEnabled = true
        settings.wgOutboundName = "US-Oregon-WG"
        settings.ruleProviderName = "managed-apps"
        settings.blockRuleProviderName = "managed-apps-block"
        settings.ruleProviderPath = AppSettings.clashVergeSafeRuleProviderPath(homeDirectory: home)
        settings.blockRuleProviderPath = AppSettings.clashVergeSafeBlockRuleProviderPath(homeDirectory: home)
        return settings
    }

    private func dir(_ home: URL) -> URL {
        AppSettings.clashVergeSupportDir(homeDirectory: home).appendingPathComponent("profiles")
    }

    @Test("installPersistentIntegration patches Clash Verge's default Script.js and backs up the original")
    func testInstallPatchesDefaultScript() throws {
        let home = try makeHome()
        defer { try? FileManager.default.removeItem(at: home) }
        let settings = makeSettings(home: home)
        let scriptURL = dir(home).appendingPathComponent("Script.js")
        let backupURL = dir(home).appendingPathComponent("Script.js.routeguard.bak")

        // Before: Clash Verge's untouched default script, so nothing survives a Verge-side regeneration.
        #expect(ClashVergeConfigPatcher.hasInstalledClashVergeIntegration(homeDirectory: home) == false)

        let written = try ClashVergeConfigPatcher.installPersistentIntegration(
            settings: settings,
            managedRules: ["PROCESS-PATH-REGEX,^/Applications/ChatGPT\\.app(/|$)"],
            blockRules: [],
            homeDirectory: home
        )

        #expect(written.contains(scriptURL.path))
        let script = try String(contentsOf: scriptURL, encoding: .utf8)
        #expect(script.contains(ClashVergeConfigPatcher.scriptStartMarker))
        #expect(script.contains("RULE-SET,managed-apps,US-Oregon-WG"))
        // The user's own `main` is preserved and still runs.
        #expect(script.contains("function __rgUserMain(config, profileName)"))
        #expect(ClashVergeConfigPatcher.hasInstalledClashVergeIntegration(homeDirectory: home) == true)

        // The pristine script is kept as a restore point.
        let backup = try String(contentsOf: backupURL, encoding: .utf8)
        #expect(backup.contains("function main(config, profileName)"))
        #expect(!backup.contains(ClashVergeConfigPatcher.scriptStartMarker))
    }

    @Test("installPersistentIntegration is idempotent and never overwrites the pristine backup")
    func testInstallIsIdempotentAndKeepsBackupPristine() throws {
        let home = try makeHome()
        defer { try? FileManager.default.removeItem(at: home) }
        var settings = makeSettings(home: home)
        let scriptURL = dir(home).appendingPathComponent("Script.js")
        let backupURL = dir(home).appendingPathComponent("Script.js.routeguard.bak")

        _ = try ClashVergeConfigPatcher.installPersistentIntegration(settings: settings, managedRules: [], blockRules: [], homeDirectory: home)
        let first = try String(contentsOf: scriptURL, encoding: .utf8)

        // Re-running with the same settings changes nothing.
        let second = try ClashVergeConfigPatcher.installPersistentIntegration(settings: settings, managedRules: [], blockRules: [], homeDirectory: home)
        #expect(second.isEmpty)
        #expect(try String(contentsOf: scriptURL, encoding: .utf8) == first)

        // Changing the outbound updates the script in place...
        settings.wgOutboundName = "Tokyo-WG"
        let third = try ClashVergeConfigPatcher.installPersistentIntegration(settings: settings, managedRules: [], blockRules: [], homeDirectory: home)
        #expect(third.contains(scriptURL.path))
        let updated = try String(contentsOf: scriptURL, encoding: .utf8)
        #expect(updated.contains("RULE-SET,managed-apps,Tokyo-WG"))
        #expect(!updated.contains("RULE-SET,managed-apps,US-Oregon-WG"))
        // ...without turning the already-patched script into the "original" backup.
        #expect(try String(contentsOf: backupURL, encoding: .utf8).contains(ClashVergeConfigPatcher.scriptStartMarker) == false)
    }

    @Test("installPersistentIntegration preserves a user's own script logic")
    func testInstallPreservesUserScript() throws {
        let home = try makeHome()
        defer { try? FileManager.default.removeItem(at: home) }
        let settings = makeSettings(home: home)
        let scriptURL = dir(home).appendingPathComponent("Script.js")
        let userScript = """
        // my own rules
        const main = (config) => {
          config.rules = config.rules || [];
          config.rules.push("DOMAIN,example.com,DIRECT");
          return config;
        };
        """
        try userScript.write(to: scriptURL, atomically: true, encoding: .utf8)

        _ = try ClashVergeConfigPatcher.installPersistentIntegration(settings: settings, managedRules: [], blockRules: [], homeDirectory: home)
        let script = try String(contentsOf: scriptURL, encoding: .utf8)
        #expect(script.contains("const __rgUserMain = (config) =>"))
        #expect(script.contains("config.rules.push(\"DOMAIN,example.com,DIRECT\")"))
        #expect(script.contains("RULE-SET,managed-apps,US-Oregon-WG"))
    }

    @Test("installPersistentIntegration does nothing without an outbound or a Clash Verge directory")
    func testInstallRequiresOutboundAndDirectory() throws {
        let home = try makeHome()
        defer { try? FileManager.default.removeItem(at: home) }
        var settings = makeSettings(home: home)
        settings.wgOutboundName = ""
        let scriptURL = dir(home).appendingPathComponent("Script.js")
        let before = try String(contentsOf: scriptURL, encoding: .utf8)

        #expect(try ClashVergeConfigPatcher.installPersistentIntegration(settings: settings, managedRules: [], blockRules: [], homeDirectory: home).isEmpty)
        #expect(try String(contentsOf: scriptURL, encoding: .utf8) == before)

        let emptyHome = FileManager.default.temporaryDirectory.appendingPathComponent("rg-verge-empty-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: emptyHome, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: emptyHome) }
        settings.wgOutboundName = "US-Oregon-WG"
        #expect(try ClashVergeConfigPatcher.installPersistentIntegration(settings: settings, managedRules: [], blockRules: [], homeDirectory: emptyHome).isEmpty)
    }
}
