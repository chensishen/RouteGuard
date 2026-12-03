import Testing
@testable import RouteGuardCore

@Suite("AppPathMatcher Tests")
struct AppPathMatcherTests {
    @Test("Matches app main binary and nested Helper processes without prefix collisions")
    func testPrefixBoundaryAndHelpers() {
        let wechat = ManagedApp(
            id: "wechat",
            name: "WeChat",
            bundleID: "com.tencent.xinWeChat",
            bundlePath: "/Applications/WeChat.app",
            extraPaths: ["/usr/local/bin/wechat-cli"]
        )
        let wechat2 = ManagedApp(
            id: "wechat2",
            name: "WeChat2",
            bundleID: "com.example.WeChat2",
            bundlePath: "/Applications/WeChat.app2"
        )

        let helper = "/Applications/WeChat.app/Contents/MacOS/WeChatAppEx.app/Contents/Frameworks/WeChatAppEx Framework.framework/Versions/C/Helpers/WeChatAppEx Helper.app/Contents/MacOS/WeChatAppEx Helper"
        let matchedHelper = AppPathMatcher.match(processPath: helper, apps: [wechat, wechat2])
        #expect(matchedHelper?.id == "wechat")

        let matchedCLI = AppPathMatcher.match(processPath: "/usr/local/bin/wechat-cli", apps: [wechat, wechat2])
        #expect(matchedCLI?.id == "wechat")

        let matchedSibling = AppPathMatcher.match(processPath: "/Applications/WeChat.app2/Contents/MacOS/WeChat2", apps: [wechat, wechat2])
        #expect(matchedSibling?.id == "wechat2")

        let unmatched = AppPathMatcher.match(processPath: "/Applications/WeChatBackup.app/Contents/MacOS/App", apps: [wechat, wechat2])
        #expect(unmatched == nil)
    }

    @Test("Longest prefix wins when nested apps are both managed")
    func testLongestPrefixWins() {
        let parent = ManagedApp(id: "parent", name: "Parent", bundleID: "p", bundlePath: "/Applications/Suite.app")
        let nested = ManagedApp(id: "nested", name: "Nested", bundleID: "n", bundlePath: "/Applications/Suite.app/Contents/Helpers/Tool.app")

        let target = "/Applications/Suite.app/Contents/Helpers/Tool.app/Contents/MacOS/Tool"
        let matched = AppPathMatcher.match(processPath: target, apps: [parent, nested])
        #expect(matched?.id == "nested")
    }
}
