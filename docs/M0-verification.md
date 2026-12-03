# M0 阶段实机验证报告

验证时间：2026-12-02  
验证环境：macOS 27.2.1 (`BuildVersion 26B131`, `arm64`)，Swift 6.4.2 (`arm64-apple-macosx27.2.0`)

## 1. 客户端与接入方式结论

经过对本机运行中的 FlClash 实例及配置（只读检查，未修改任何现有配置）验证，确定采用设计文档第 4 节中的 **方案 A + 模式 1（FlClash 控制接口模式）**。

| 验证项 | 实测结果 | 对架构与实现的影响 |
| --- | --- | --- |
| 主客户端 | `/Applications/FlClash.app`（同时存在 `/Applications/Clash Verge.app` 作备选） | 默认按 FlClash 路径与 JS 覆写逻辑引导，同时兼容 Clash Verge Rev Merge 配置 |
| 运行进程 | `FlClash` (admin)、`FlClashCore` (root) | `FlClashCore` 以 `root` 权限运行并提供 TUN 接口 |
| 内核版本 | Mihomo `v1.19.33`（`meta: true`） | 支持 `PROCESS-PATH-REGEX`、`classical` 文件规则集及 `/providers/rules/:name` 热更新 |
| 控制接口 | `http://127.0.0.1:9090`，带 Bearer `secret` | 可直接通过 REST API 读取 `/configs`、`/proxies`、`/rules`、`/providers/rules`、`/connections` 并执行热更新与连接断开 |
| TUN 状态 | `enable: true`，设备 `utun8`，`stack: Mixed`，`auto-route: true`，`inet4-address: ["198.18.0.1/30"]`，`ipv6: false` | 满足 TUN 接管与 IPv6 防泄漏前置条件 |
| WireGuard 出站 | 存在出站 `US-Oregon-WG`（`type: "WireGuard"`） | 规则可直接指向该 WireGuard 出站名本身，不经过可回退的策略组 |
| DNS 配置 | `enhanced-mode: fake-ip`，但当前 `dns.respect-rules: false` | 首次配置向导与诊断页面须明确检查并提示在覆写中开启 `dns.respect-rules: true` |

## 2. 关键接口实测细节（防止实现踩坑）

### 2.1 `/connections` 出站链（`chains`）顺序

实测 `/connections` 返回示例：
- `chains: ["US-Oregon-WG", "PROXY"]`, `rule: "RuleSet"`, `rulePayload: "proxy"`
- `chains: ["DIRECT", "苹果服务"]`, `rule: "RuleSet"`, `rulePayload: "icloud"`
- `chains: ["US-Oregon-WG", "PROXY", "漏网之鱼"]`, `rule: "Match"`, `rulePayload: ""`

**结论**：Mihomo `/connections` 中 `chains` 数组是**从最底层实际出口到最顶层策略组**排列的，即 **`chains.first` 才是真实出口出站**，而非 `chains.last`。统计采集器与偏离校验必须以 `chains.first == wgOutboundName` 为准。

### 2.2 `/rules` 规则类型格式

实测 `/rules` 返回 `type` 为 PascalCase 字符串（如 `"RuleSet"`, `"IPCIDR"`, `"Match"`），`extra.disabled` 表示是否禁用。规则位置校验需对 `type` 做大小写及连字符归一化（如 `ruleset` 匹配 `RuleSet` / `RULE-SET`）。

### 2.3 非 root 进程监听 root 内核退出（`kqueue EVFILT_PROC`）

实测非 root 用户对 `FlClashCore`（`root` 进程）注册 `kqueue(EVFILT_PROC, NOTE_EXIT)` 返回成功，无需额外特权 helper 即可实现亚秒级内核退出事件捕获。需要注意：`proc_pidpath` 对部分 root 进程可能受限，因此内核 PID 发现需同时支持 `proc_listallpids` + `proc_pidpath` 与 `/bin/ps -axo pid=,comm=` 兜底。

### 2.4 `lsof` 与 TUN 旁路识别

实测经 `FlClashCore` TUN 转发的 socket 在 `lsof -nP -i` 中表现为本地地址属于 TUN 网段（如 `198.18.0.1:53773->157.148.61.140:8080 (ESTABLISHED)`）。若应用绕过 TUN 直接绑定物理网卡（如 `192.168.x.x` 或 `10.x.x.x`），`lsof` 会暴露其物理网卡本地 IP，可作为旁路巡检（6.5 节）的可靠判据。

## 3. 规则格式与防漏匹配验证

- FlClash 现有 `config.yaml` 中包含 `private`、`lancidr`、`IPCIDR` 等前导规则。为了保证受管应用不发生泄漏，`RULE-SET,managed-apps,<WireGuard 出站名>` 必须通过 FlClash 覆写置顶（排在 `private`、`lancidr`、`GEOIP`、`DIRECT` 等直连规则之前；仅当用户显式开启「放行局域网」时才允许私网规则置前）。
- 采用 `PROCESS-PATH-REGEX,^/Applications/Example\.app(/|$)` 格式并在 YAML 中用单引号包裹（内部单引号按 `''` 转义），可同时匹配 `.app` 内主进程及 `Contents/Frameworks/.../Helper.app/...` 等全部子进程，并避免 `/Applications/Foo.app` 误匹配 `/Applications/Foo.app2`。

## 4. 本机 CommandLineTools 编译与测试环境说明

- 本机仅安装了 Xcode CommandLineTools，未安装完整 `Xcode.app`。
- 默认 `MacOSX27.2.sdk` 将 `SwiftUI.State` 声明为 `SwiftUIMacros` 外部宏，而 CommandLineTools 未附带 `SwiftUIMacros` 插件；同目录下的 `MacOSX26.5.sdk` 中 `SwiftUI.State` 为标准 `@propertyWrapper`，因此 `scripts/build-app.sh` 与 `scripts/test.sh` 在无 Xcode 环境下会自动使用 `SDKROOT=/Library/Developer/CommandLineTools/SDKs/MacOSX26.5.sdk`。
- CommandLineTools 将 `libTestingMacros.dylib` 放在 `usr/lib/swift/host/plugins/testing/` 子目录，因此 `scripts/test.sh` 会自动附带 `-Xswiftc -load-plugin-library -Xswiftc .../libTestingMacros.dylib` 与 `--disable-xctest` 执行 Swift Testing 用例。
