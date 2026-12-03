import Foundation
import Testing
@testable import RouteGuardCore

@Suite("RuleGenerator Tests")
struct RuleGeneratorTests {
    @Test("Regex escaping handles spaces, dots, plus, parentheses, and quotes")
    func testRegexEscapingAndQuoting() {
        let path = "/Applications/My App+ (Beta)'s.app"
        let formatted = RuleGenerator.formatProcessPathRule(for: path)
        #expect(formatted == "  - 'PROCESS-PATH-REGEX,^/Applications/My App\\+ \\(Beta\\)''s\\.app(/|$)'")

        // Verify generated regex matches main binary & Helper subprocesses, but NOT sibling .app2
        let escaped = RuleGenerator.escapeRegex(path)
        let pattern = "^\(escaped)(/|$)"
        let regex = try! NSRegularExpression(pattern: pattern)

        let helperPath = "/Applications/My App+ (Beta)'s.app/Contents/Frameworks/Helper.app/Contents/MacOS/Helper"
        let siblingPath = "/Applications/My App+ (Beta)'s.app2/Contents/MacOS/Evil"

        let helperRange = NSRange(helperPath.startIndex..<helperPath.endIndex, in: helperPath)
        let siblingRange = NSRange(siblingPath.startIndex..<siblingPath.endIndex, in: siblingPath)
        #expect(regex.firstMatch(in: helperPath, range: helperRange) != nil)
        #expect(regex.firstMatch(in: siblingPath, range: siblingRange) == nil)
    }

    @Test("Master switch off excludes apps while keeping EgressProbe")
    func testMasterDisabledAndProbe() {
        let apps = [
            ManagedApp(name: "WeChat", bundleID: "com.tencent.xinWeChat", bundlePath: "/Applications/WeChat.app", enabled: true),
            ManagedApp(name: "Telegram", bundleID: "ru.keepcoder.Telegram", bundlePath: "/Applications/Telegram.app", enabled: false)
        ]

        let yamlOff = RuleGenerator.generateYAML(
            apps: apps,
            masterEnabled: false,
            egressProbePath: "/Applications/RouteGuard.app/Contents/Helpers/EgressProbe"
        )
        #expect(yamlOff.contains("EgressProbe"))
        #expect(!yamlOff.contains("WeChat.app"))
        #expect(!yamlOff.contains("Telegram.app"))

        let yamlOn = RuleGenerator.generateYAML(
            apps: apps,
            masterEnabled: true,
            egressProbePath: nil
        )
        #expect(yamlOn.contains("WeChat\\.app(/|$)"))
        #expect(!yamlOn.contains("Telegram\\.app"))
    }

    @Test("Empty state emits valid payload: [] YAML and writes atomically")
    func testEmptyPayloadAndAtomicWrite() throws {
        let yaml = RuleGenerator.generateYAML(apps: [], masterEnabled: true, egressProbePath: nil)
        #expect(yaml.contains("payload: []"))

        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("routeguard-test-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let fileURL = tempDir.appendingPathComponent("managed-apps.yaml")

        try RuleGenerator.writeAtomically(yaml: yaml, to: fileURL.path)
        let content1 = try String(contentsOf: fileURL, encoding: .utf8)
        #expect(content1 == yaml)

        let updated = RuleGenerator.generateYAML(
            apps: [ManagedApp(name: "App", bundleID: "id", bundlePath: "/Applications/App.app", extraPaths: ["/usr/local/bin/helper"])],
            masterEnabled: true
        )
        try RuleGenerator.writeAtomically(yaml: updated, to: fileURL.path)
        let content2 = try String(contentsOf: fileURL, encoding: .utf8)
        #expect(content2.contains("App\\.app"))
        #expect(content2.contains("/usr/local/bin/helper"))
    }

    @Test("Unified logic: line ON routes all enabled apps to WG; line OFF moves all enabled apps to REJECT")
    func testUnifiedLineOnAndOffDisconnect() {
        let chrome = ManagedApp(
            name: "Google Chrome",
            bundleID: "com.google.Chrome",
            bundlePath: "/Applications/Google Chrome.app",
            enabled: true
        )
        let claude = ManagedApp(
            name: "Claude",
            bundleID: "com.anthropic.claudefordesktop",
            bundlePath: "/Applications/Claude.app",
            enabled: true
        )
        let disabledApp = ManagedApp(
            name: "Safari",
            bundleID: "com.apple.Safari",
            bundlePath: "/Applications/Safari.app",
            enabled: false
        )

        // Line ON (blockAllManaged == false): all enabled apps go to WG YAML, block YAML is empty
        let wgWhenLineOn = RuleGenerator.generateYAML(
            apps: [chrome, claude, disabledApp],
            masterEnabled: true,
            blockAllManaged: false,
            egressProbePath: "/Applications/RouteGuard.app/Contents/Helpers/EgressProbe"
        )
        #expect(wgWhenLineOn.contains("Google Chrome\\.app"))
        #expect(wgWhenLineOn.contains("Claude\\.app"))
        #expect(!wgWhenLineOn.contains("Safari\\.app"))
        #expect(wgWhenLineOn.contains("EgressProbe"))

        let blockWhenLineOn = RuleGenerator.generateBlockYAML(
            apps: [chrome, claude, disabledApp],
            masterEnabled: true,
            blockAllManaged: false
        )
        #expect(blockWhenLineOn.contains("payload: []"))

        // Line OFF (blockAllManaged == true): all enabled apps move to block YAML (REJECT), EgressProbe stays in WG YAML
        let wgWhenLineOff = RuleGenerator.generateYAML(
            apps: [chrome, claude, disabledApp],
            masterEnabled: true,
            blockAllManaged: true,
            egressProbePath: "/Applications/RouteGuard.app/Contents/Helpers/EgressProbe"
        )
        #expect(!wgWhenLineOff.contains("Google Chrome\\.app"))
        #expect(!wgWhenLineOff.contains("Claude\\.app"))
        #expect(wgWhenLineOff.contains("EgressProbe"))

        let blockWhenLineOff = RuleGenerator.generateBlockYAML(
            apps: [chrome, claude, disabledApp],
            masterEnabled: true,
            blockAllManaged: true
        )
        #expect(blockWhenLineOff.contains("Google Chrome\\.app"))
        #expect(blockWhenLineOff.contains("Claude\\.app"))
        #expect(!blockWhenLineOff.contains("Safari\\.app"))
    }

    @Test("RuleGenerator sanitizes newlines in comments and rejects control characters in paths")
    func testRuleGeneratorSanitization() {
        #expect(RuleGenerator.formatProcessPathRule(for: "/Applications/Bad\n- MATCH,DIRECT.app") == nil)
        #expect(RuleGenerator.formatProcessPathRule(for: "/Applications/Bad\r.app") == nil)
        #expect(RuleGenerator.formatProcessPathRule(for: "/Applications/Bad\0.app") == nil)

        let sneakyApp = ManagedApp(
            name: "Evil\n- MATCH,DIRECT",
            bundleID: "com.evil\r\napp",
            bundlePath: "/Applications/Good.app",
            enabled: true
        )
        let yaml = RuleGenerator.generateYAML(apps: [sneakyApp], masterEnabled: true)
        #expect(!yaml.contains("\n- MATCH,DIRECT"))
        #expect(yaml.contains("PROCESS-PATH-REGEX,^/Applications/Good\\.app(/|$)"))
    }
}
