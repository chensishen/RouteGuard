import Foundation

public enum OverrideSnippetGenerator {
    public static func flClashJavaScript(settings: AppSettings) -> String {
        let providerName = jsEscaped(settings.ruleProviderName)
        let providerPath = jsEscaped(settings.ruleProviderPath)
        let blockProviderName = jsEscaped(settings.blockRuleProviderName)
        let blockProviderPath = jsEscaped(settings.blockRuleProviderPath)
        let outbound = jsEscaped(settings.wgOutboundName.isEmpty ? "US-Oregon-WG" : settings.wgOutboundName)
        let blockRuleLine = "RULE-SET,\(blockProviderName),REJECT"
        let ruleLine = "RULE-SET,\(providerName),\(outbound)"

        return """
        // RouteGuard FlClash 覆写脚本（粘贴到 FlClash -> 配置 -> 覆写/脚本）
        function main(config) {
          config["ipv6"] = false;
          config["find-process-mode"] = "always";

          config["dns"] = config["dns"] || {};
          config["dns"]["enable"] = true;
          config["dns"]["enhanced-mode"] = "fake-ip";
          config["dns"]["respect-rules"] = true;

          config["rule-providers"] = config["rule-providers"] || {};
          config["rule-providers"]["\(blockProviderName)"] = {
            type: "file",
            behavior: "classical",
            path: "\(blockProviderPath)"
          };
          config["rule-providers"]["\(providerName)"] = {
            type: "file",
            behavior: "classical",
            path: "\(providerPath)"
          };

          const blockRule = "\(blockRuleLine)";
          const managedRule = "\(ruleLine)";
          const rules = Array.isArray(config["rules"]) ? config["rules"] : [];
          const filtered = rules.filter((r) => r !== managedRule && r !== blockRule);
          \(settings.allowLAN ? """
          // 已开启「放行局域网」：保留私网/LAN 规则在最前，其余规则全部排在受管规则之后
          const lanRules = [];
          const otherRules = [];
          for (const r of filtered) {
            if (/^(RULE-SET,(private|lancidr|lan),|GEOIP,LAN,)/i.test(String(r))) {
              lanRules.push(r);
            } else {
              otherRules.push(r);
            }
          }
          config["rules"] = [...lanRules, blockRule, managedRule, ...otherRules];
          """ : """
          // 默认严格模式：受管应用断网与线路规则置顶，排在 private/lancidr/GEOIP 等全部直连规则之前
          config["rules"] = [blockRule, managedRule, ...filtered];
          """)

          return config;
        }
        """
    }

    public static func clashVergeMergeYAML(settings: AppSettings) -> String {
        let providerName = yamlKeyOrScalarSafe(settings.ruleProviderName)
        let blockProviderName = yamlKeyOrScalarSafe(settings.blockRuleProviderName)

        return """
        # RouteGuard Clash Verge Rev Merge 覆写配置（全局扩展覆写 Merge.yaml + 全局脚本 Script.js）
        # 说明：Clash Verge Rev 2.x 会忽略 Merge.yaml 中的 prepend-rules，因此置顶规则由全局 Script.js 自动注入，
        # 「一键修复 Clash Verge 配置」会自动写入 Merge.yaml 与 Script.js。
        ipv6: false
        find-process-mode: always

        dns:
          enable: true
          ipv6: false
          enhanced-mode: fake-ip
          respect-rules: true
          proxy-server-nameserver:
            - "223.5.5.5"
            - "119.29.29.29"

        rule-providers:
          \(blockProviderName):
            type: inline
            behavior: classical
            payload: []
          \(providerName):
            type: inline
            behavior: classical
            payload: []
        """
    }

    public static func mihomoSnippetYAML(settings: AppSettings) -> String {
        let providerName = yamlKeyOrScalarSafe(settings.ruleProviderName)
        let providerPath = yamlSingleQuotedSafe(settings.ruleProviderPath)
        let blockProviderName = yamlKeyOrScalarSafe(settings.blockRuleProviderName)
        let blockProviderPath = yamlSingleQuotedSafe(settings.blockRuleProviderPath)
        let outbound = yamlSingleQuotedSafe(settings.wgOutboundName.isEmpty ? "US-Oregon-WG" : settings.wgOutboundName)

        return """
        # 通用 Mihomo 片段
        ipv6: false
        find-process-mode: always

        dns:
          enable: true
          enhanced-mode: fake-ip
          respect-rules: true

        rule-providers:
          \(blockProviderName):
            type: file
            behavior: classical
            path: '\(blockProviderPath)'
          \(providerName):
            type: file
            behavior: classical
            path: '\(providerPath)'

        rules:
          - 'RULE-SET,\(blockProviderName),REJECT'
          - 'RULE-SET,\(providerName),\(outbound)'
          # 原有规则放在下方...
        """
    }

    private static func jsEscaped(_ value: String) -> String {
        value
            .replacingOccurrences(of: "\r", with: "")
            .replacingOccurrences(of: "\n", with: "")
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
    }

    private static func yamlKeyOrScalarSafe(_ value: String) -> String {
        value
            .replacingOccurrences(of: "\r", with: "")
            .replacingOccurrences(of: "\n", with: "")
            .replacingOccurrences(of: ":", with: "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private static func yamlSingleQuotedSafe(_ value: String) -> String {
        value
            .replacingOccurrences(of: "\r", with: "")
            .replacingOccurrences(of: "\n", with: "")
            .replacingOccurrences(of: "'", with: "''")
    }
}
