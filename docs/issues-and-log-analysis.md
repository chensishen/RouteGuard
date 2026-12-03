# RouteGuard 问题排查与日志分析报告

## 1. 文档概述

- **整理日期**：2026-12-03
- **运行环境**：
  - 操作系统：macOS `arm64`（本地编译与打包环境 SDK `MacOSX26.5.sdk`）
  - 代理客户端：Clash Verge Rev `2.5.8`（Service Mode：`clash-verge-service` + `verge-mihomo` Mihomo `v1.19.32`）
  - 管控应用：RouteGuard `0.1.0`
- **日志与证据来源**：
  - 守护进程日志：`/Library/Logs/RouteGuardDaemon.log`
  - 应用告警数据库：`~/Library/Application Support/RouteGuard/routeguard.sqlite`（`alerts`、`settings`、`managed_apps` 表）
  - Clash Verge 运行日志：`~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/logs/latest.log`、`2026-12-03_11-11-04.log`
  - Clash Verge 配置文件：`~/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml`、`profiles/Merge.yaml`、`profiles/Script.js`、`dns_config.yaml`

---

## 2. 此前用户提出的全部问题汇总（按轮次）

| 轮次 | 用户提出的问题与需求 |
| :--- | :--- |
| **第 1 轮** | 1. 检查代码逻辑，保证正确性与严谨性，做出合适修改；<br>2. 尽可能少地获取用户权限；<br>3. 为将来打包为 `.dmg` 文件做准备。 |
| **第 2 轮** | 1. 对 Clash Verge 做适配；<br>2. 关闭 RouteGuard 后再重新开启，对 VPN 的监控失效；<br>3. 在第 2 条失效的情况下，所有连接都走本地，没有断网。 |
| **第 3 轮** | 把旧版本的备份和用不到的东西都删除。 |
| **第 4 轮** | 1. 不能实时检测 VPN 开启和关闭；<br>2. 在关闭 VPN 时，把已选应用的管控开关关掉，也无法恢复本地联网。 |
| **第 5 轮** | 1. 一键修复 Clash Verge 没有用；<br>2. 依然出现所有连接都走本地（未达预期）。 |
| **第 6 轮** | 结合日志与上述全部要求继续彻底排查并解决问题，并将日志错误和所有问题整理到 Markdown 文档中。 |

---

## 3. 日志与数据库错误证据摘录

### 3.1 `/Library/Logs/RouteGuardDaemon.log` 错误与异常记录

1. **HTTP 401 端口冲突、内核异常退出与多实例竞争（`13:17:32`–`13:20:17`）**
   - 原 `daemon.lock` / `logFD` 未设置 `O_CLOEXEC`，且升级或重启守护时未先清理残留的内置 `mihomo` 子进程，导致多个 `RouteGuard/embedded/mihomo` 实例（PID `13867`、`14028`、`14200`）长期作为 `root` 驻留，抢占 `127.0.0.1:19099` 控制端口与 `utun6` / `utun7`。
   - 原日志摘录：
     ```text
     [2026-12-03T05:17:33Z] Failed to enable Guardian TUN via API reload: Clash API 返回 HTTP 401: {"message":"Unauthorized"}
     [2026-12-03T05:17:33Z] Guardian Mihomo exited unexpectedly (status=0); releasing routes immediately and restarting...
     [2026-12-03T05:17:41Z] Failed to enable Guardian TUN via API reload: Clash API 返回 HTTP 401: {"message":"Unauthorized"}
     [2026-12-03T05:17:41Z] Guardian Mihomo exited unexpectedly (status=0); releasing routes immediately and restarting...
     ```
2. **孤儿 `mihomo` 规则过期导致 Chrome 走 `MATCH -> DIRECT` 泄漏（`13:19:53`–`13:20:10`）**
   - 旧版孤儿 `mihomo` 在规则集尚未覆盖或状态错乱时把流量匹配到默认 `MATCH -> DIRECT`，同时引发大量连接被拒/超时告警：
     ```text
     time="2026-12-03T13:19:53.740428000+08:00" level=info msg="[UDP] 198.20.0.1:7409(Google Chrome Helper (Aperitif)) --> 114.114.114.114:53 match Match using DIRECT"
     time="2026-12-03T13:19:53.922590000+08:00" level=info msg="[TCP] 198.20.0.1:63606(Google Chrome Helper (Aperitif)) --> 104.18.1.22:443 match Match using DIRECT"
     time="2026-12-03T13:20:06.749439000+08:00" level=warning msg="[TCP] dial DIRECT (match Match/) 198.20.0.1:57113(Google Chrome Helper (Aperitif)) --> 157.240.6.35:443 error: dial tcp 157.240.6.35:443: connect: connection refused"
     time="2026-12-03T13:20:07.246176000+08:00" level=warning msg="[TCP] dial DIRECT (match Match/) 198.20.0.1:57775(Google Chrome Helper (Aperitif)) --> 69.171.235.22:443 error: dial tcp 69.171.235.22:443: i/o timeout"
     ```
3. **关闭 VPN 后系统进程携带残留 Clash Fake-IP 访问触发 `REJECT`（`13:33:41`）**
   - 关闭 VPN TUN 或关闭离线应用管控后，若未及时刷新系统 DNS 缓存，系统或未受管应用仍可能向 Clash 之前分配的 `198.18.0.0/15` Fake-IP 发起连接并被守护阻断：
     ```text
     time="2026-12-03T13:33:41.146285000+08:00" level=info msg="[TCP] 198.20.0.1:63422(cloudd) --> 198.18.0.8:443 match IPCIDR(198.18.0.0/15) using REJECT"
     ```
4. **更新守护并重启后的最新日志状态（`14:05:37`–`14:08:51`）**
   - 3 个旧孤儿 `mihomo` 在 `14:05:37` 已全部正常关闭；新版 `RouteGuardDaemon`（`pid=17318` / `17400`）正常监听 `127.0.0.1:19099` 并进入 `YIELDED_TO_VPN`；`14:08:51` 退出时完成干净清理，进程列表中已无残留孤儿 `RouteGuard` / `embedded/mihomo` 进程。

### 3.2 `routeguard.sqlite`（`alerts` 表）告警摘录

| 类型 (`type`) | 代表 ID 与本地时间 | 告警内容摘要 | 反映的问题 |
| :--- | :--- | :--- | :--- |
| `tun_off` | ID 90–116（`2026-12-02 19:52` – `2026-12-03 01:17`） | `FlClash VPN 已停止` / `TUN（VPN）已关闭` | VPN 停止后依赖内置守护或 Kill Switch 拦截流量。 |
| `core_down` | ID 91（`12-02 19:52:33`）、ID 118–119（`12-03 01:21:02`） | `Clash 控制接口不可达（VPN 未启动或内核已停止）；内置断网保护已仅阻断受管应用联网` | 内核关闭或切换客户端期间触发断网保护。 |
| `rule_missing` | ID 101（`00:13:37`）、ID 120/122（`12:41:24`）、ID 123/125（`13:16:49`）、ID 127/128（`13:33:39`） | `未找到规则集 'managed-apps'；规则列表缺少 RULE-SET,managed-apps,US-Oregon-WG`；`置顶规则 RULE-SET,managed-apps 已失效` | 一键修复未生效、或修复后被 Clash Verge 重启/缩进折叠抹掉。 |
| `dns_leak_risk` | ID 102（`00:13:37`）、ID 121（`12:41:24`）、ID 124（`13:16:49`） | `Clash 配置 dns.respect-rules 为 false` | `dns.respect-rules` 未在配置中开启，存在 DNS 泄漏风险。 |
| `bypass_suspected` | ID 107（`12-03 00:52:12`） | `旁路巡检发现 1 条新的直连 socket（未经过 TUN）: Antigravity (192.168.137.10:56667->172.217.114.4:443)` | 受管应用脱离 TUN 走物理网卡直连。 |
| `off_route` | ID 129–137（`13:37:02`） | `应用「Google Chrome」连接 www.qualcomm.cn / my.ip.cn / 2026.ip138.com 走出了非预期出站「DIRECT」(规则: RuleSet direct)` | Clash Verge 运行态规则缺失或未置顶，Chrome 流量直接命中订阅自带 `direct` 规则走本地。 |
| `off_route` | ID 138–184（`13:37:42`、`13:39:25`、`13:40:13`） | `已设断网的应用「Google Chrome」连接 ... 未被 REJECT，走出了「US-Oregon-WG」(规则: RuleSet managed-apps / RuleSet proxy / Match)` | 在自动切为断网/切换规则瞬间存在过渡期未闭合长连接，触发集中刷屏。 |
| `outbound_fallback` | ID 94–97、117、126、143（`13:37:38`）、**ID 185（`2026-12-03 14:07:43`）** | `指定线路「US-Oregon-WG」不可用，已自动对所有受管应用断网 (REJECT) 并断开 24 条连接` | 指定 WireGuard 出站测速连续失败（或节点超时），Watchdog 自动将受管应用切入 `REJECT` 断网。 |

### 3.3 Clash Verge Rev 2.5.8 日志与内核校验错误

1. **端口 `7897` 被占用（`logs/latest.log` & `2026-12-03_11-11-04.log`）**
   ```text
   [2026-12-03 13:42:52.644] WARN [Network] mixed claiming 127.0.0.1:7897 could not hold the overlapping address 0.0.0.0:7897: Address already in use (os error 48)
   [2026-12-03 13:42:52.740] WARN [Config] Mixed proxy port 7897 is externally occupied; serving on 7900 for this session only
   ```
   - 同时发现 Clash Verge `2.5.8` 使用 `Service` 模式运行核心，真实控制接口为 Unix Socket `/var/run/clash-verge-service/users/501/verge-mihomo.sock`，而 `clash-verge.yaml` 中记录的是未使用的 Sidecar 路径 `/var/folders/.../verge-mihomo.sock`。
2. **Service Mode `SAFE_PATHS` 拒绝外部 `type: file` 规则集**
   - `verge-mihomo` 在 Service Mode 下 `-d` 位于 `/Library/Application Support/clash-verge-service/users/501/runtime`，读取用户目录下 `type: file` 的外部 YAML 会触发校验错误：`path is not subpath of home directory or SAFE_PATHS`。
3. **Mihomo `respect-rules` 与 `proxy-server-nameserver` 强约束**
   - 开启 `dns.respect-rules: true` 时若 `dns.proxy-server-nameserver` 为空，Mihomo 校验报错：`if "respect-rules" is turned on, "proxy-server-nameserver" cannot be empty`。
4. **0 空格 YAML 缩进折叠（导致一键修复表面成功实则未写入）**
   - 实测 `clash-verge.yaml` 的 `rules:` 使用 0 空格缩进（`- IP-CIDR,...`），早期补丁在首行后插入 2 空格的 `- 'RULE-SET,...'`，YAML 将其折叠进第 0 条 `IP-CIDR` 字符串中，导致 `/rules` 根本没有 `managed-apps`。
5. **Clash Verge 2.5.8 忽略 `Merge.yaml` 中的 `prepend-rules:`**
   - 核查 Clash Verge 主程序符号与 `13:42:52` 重启后的 `clash-verge.yaml`：Clash Verge 2.5.8 的增强流水线（`enhance::merge` / `enhance::script`）不支持 `prepend-rules:`；因此 `Merge.yaml` 虽保留了 `managed-apps` 规则集，但 Clash Verge 一重启，`rules:` 列表里的 `RULE-SET,managed-apps` 即被丢弃。全局持久化必须配合 `profiles/Script.js` 注入规则。

---

## 4. 问题根因与修复对照表

| 问题分类 | 根本原因 | 已落地的修复与关键文件 | 当前状态 |
| :--- | :--- | :--- | :--- |
| **Clash Verge 无法识别 / 一键修复无效** | Service Mode 使用 `/var/run/clash-verge-service/users/<uid>/verge-mihomo.sock`、拒绝外部 `type: file`、`respect-rules` 依赖非空 `proxy-server-nameserver`、0 空格 YAML 缩进折叠、且忽略 `Merge.yaml` 的 `prepend-rules:`。 | [ClashConfigDiscovery.swift](file:///Users/example/Documents/Antigra/防封号/Sources/RouteGuardCore/Clash/ClashConfigDiscovery.swift)<br>[ClashVergeConfigPatcher.swift](file:///Users/example/Documents/Antigra/防封号/Sources/RouteGuardCore/Rules/ClashVergeConfigPatcher.swift)<br>[ClashAPIClient.swift](file:///Users/example/Documents/Antigra/防封号/Sources/RouteGuardCore/Clash/ClashAPIClient.swift)<br>改用 `inline` 规则集 + `PUT /configs?force=false` + 对齐 `tun.enable` + 写入 `profiles/Script.js` 全局脚本并做重加载后校验。 | **已修复**（44 项单测与 `/tmp` `osascript`/`verge-mihomo -t` 实测通过） |
| **关闭再重开 RouteGuard 后监控失效 & 走本地** | 重开时 `armed` 重置为 `false`（或依赖未同步的 `onboardingCompleted`），且缺少自动检测 Clash Verge 规则丢失并自愈重加载的逻辑。 | [WatchdogService.swift](file:///Users/example/Documents/Antigra/防封号/Sources/RouteGuardCore/Watchdog/WatchdogService.swift)<br>[AppCoordinator.swift](file:///Users/example/Documents/Antigra/防封号/Sources/RouteGuard/State/AppCoordinator.swift)<br>重开只要已配置出站即自动布防；发现 Clash Verge 规则丢失时自动执行热重载自愈并关闭旧直连。 | **已修复** |
| **无法实时检测 VPN 开 / 关状态** | 仅检测接口或进程存在性，未将实时 `coreReachable && tunEnabled`、端口切换/重连与跨客户端回退同步至界面；同时界面未区分「VPN 已开但规则未生效」与「VPN 已关」。 | [WatchdogService.swift](file:///Users/example/Documents/Antigra/防封号/Sources/RouteGuardCore/Watchdog/WatchdogService.swift)<br>[CoreProcessMonitor.swift](file:///Users/example/Documents/Antigra/防封号/Sources/RouteGuardCore/Watchdog/CoreProcessMonitor.swift)<br>[MainWindowView.swift](file:///Users/example/Documents/Antigra/防封号/Sources/RouteGuard/Views/MainWindowView.swift)<br>[MenuBarView.swift](file:///Users/example/Documents/Antigra/防封号/Sources/RouteGuard/Views/MenuBarView.swift) | **已修复** |
| **关 VPN 时关闭应用管控仍无法本地联网** | 关闭总开关或单个应用后，系统 DNS 缓存残留 `198.18.x.x` Fake-IP；离线切换还误抛 Clash API 不可达错误；旧版 setuid 守护不响应 `SIGTERM`/IPC `shutdown` 导致路由未即时撤销。 | [GuardianDaemon.swift](file:///Users/example/Documents/Antigra/防封号/Sources/RouteGuardDaemon/GuardianDaemon.swift)<br>[GuardianIPCClient.swift](file:///Users/example/Documents/Antigra/防封号/Sources/RouteGuardCore/Guardian/GuardianIPCClient.swift)<br>[AppCoordinator.swift](file:///Users/example/Documents/Antigra/防封号/Sources/RouteGuard/State/AppCoordinator.swift)<br>[RouteGuardDaemon/main.swift](file:///Users/example/Documents/Antigra/防封号/Sources/RouteGuardDaemon/main.swift)<br>支持 `shutdown` IPC、DNS 缓存刷新、`O_CLOEXEC` 与单实例锁，关闭主开关或应用后立即释放策略并刷新 DNS。 | **已修复** |
| **HTTP 401 与多 `mihomo` 孤儿进程残留** | `lockFD` 继承泄露且更新 `RouteGuard.app` 后用户沿用旧 setuid 守护，遗留 3 个 `mihomo` 抢占 `127.0.0.1:19099`。 | [GuardianInstaller.swift](file:///Users/example/Documents/Antigra/防封号/Sources/RouteGuardCore/Guardian/GuardianInstaller.swift)<br>[GuardianDaemon.swift](file:///Users/example/Documents/Antigra/防封号/Sources/RouteGuardDaemon/GuardianDaemon.swift)<br>[MainWindowView.swift](file:///Users/example/Documents/Antigra/防封号/Sources/RouteGuard/Views/MainWindowView.swift)<br>增加 401 自动清理抢占进程、更新提示横幅；从 14:05 日志可见旧孤儿已全部退出。 | **已修复** |
| **测速误触发 `lineDownBlocked` & 过渡期 `off_route` 刷屏** | 规则切换期间异步关闭旧连接需要时间，或单次 `gstatic` 3.5s 超时导致误判线路失效并触发 `REJECT` 刷屏告警。 | [TrafficCollector.swift](file:///Users/example/Documents/Antigra/防封号/Sources/RouteGuardCore/Traffic/TrafficCollector.swift)<br>[WatchdogService.swift](file:///Users/example/Documents/Antigra/防封号/Sources/RouteGuardCore/Watchdog/WatchdogService.swift)<br>增加 `gstatic` + `cp.cloudflare.com` 双源 5s 测速、3 次连续失败阈值、过渡期 2.5s `off_route` 告警抑制。 | **已修复**（但真实节点超时仍会触发，见第 5 节） |
| **最小权限、代码收敛与 DMG 打包** | 移除 LaunchDaemon，改用随应用启停的内置 setuid 守护（仅内置断网保护需一次授权）；清理 `.routeguard.bak` 旧备份、`Rules` 残留目录与废弃接口；生成标准 `.app` + `.dmg`。 | [build-app.sh](file:///Users/example/Documents/Antigra/防封号/scripts/build-app.sh)<br>[build-dmg.sh](file:///Users/example/Documents/Antigra/防封号/scripts/build-dmg.sh)<br>[RouteGuard-0.1.0-arm64.dmg](file:///Users/example/Documents/Antigra/防封号/dist/RouteGuard-0.1.0-arm64.dmg) | **已完成**（23 MB DMG 校验 `VALID`） |

---

## 5. 当前仍需关注与后续排查项

1. **`2026-12-03 14:07:43` 出现的 Alert #185（`outbound_fallback`）**
   - 现象：在清理完孤儿进程后的最近一次运行中（`14:07:43`），数据库仍记录了 `指定线路「US-Oregon-WG」不可用，已自动对所有受管应用断网 (REJECT) 并断开 24 条连接`。
   - 排查方向：说明 Clash Verge 内核调用 `/proxies/US-Oregon-WG/delay` 测速连续失败。这可能源自 `US-Oregon-WG` 节点自身握手/链路真实不可通，或内置测试 URL（`gstatic`/`cp.cloudflare.com`）在该 WireGuard 出口下超时，建议在 Clash Verge 面板直接测速 `US-Oregon-WG` 验证链路连通性。
2. **「关闭窗口」与「完全退出 `RouteGuard.app`（`Cmd+Q`）」的行为边界**
   - 为落实最小权限（不安装开机后台 `LaunchDaemon`），关闭主窗口时应用会在菜单栏后台保持防护与守护进程运行；当用户显式 `Cmd+Q` 完全退出 `RouteGuard.app` 时，`RouteGuardDaemon` 会跟随退出并释放内核路由，避免本机失去控制面板后永久处于半断网状态。如果要求主程序完全退出后仍持续全系统断网，则需在最小权限原则与安装独立系统服务之间重新取舍。

---

## 6. 2026-12-03 复查结论与修正（以实测为准）

本节记录对第 4 节「已修复」结论的复查。**第 4 节中部分「已修复」的判断并不成立**，以下以实测证据为准。

### 6.1 对第 4、5 节结论的更正

| 原结论 | 复查结果 | 证据 |
| :--- | :--- | :--- |
| 第 5.1 节：Alert #185 是 `US-Oregon-WG` 节点自身不可通或测试 URL 超时 | **不成立。线路本身正常**，是 RouteGuard 的误判 | 对运行中的内核连续发起 150 次以上 `/proxies/US-Oregon-WG/delay`，全部返回 `200`（约 0.9 s），无一次超时 |
| 第 4 节「一键修复无效」已修复 | **部分不成立**。持久化脚本从未被写入 | `profiles/Script.js` 修改时间仍为 05-07，内容是 Clash Verge 默认模板；只有 `Merge.yaml` 与 `clash-verge.yaml` 被改过 |
| 第 4 节「关 VPN 时关闭应用管控仍无法本地联网」已修复 | **不成立**（VPN 开启时关闭管控的场景） | 守护进程只在「离开 BLOCKING」时刷新 DNS；VPN 开启时守护处于 `YIELDED_TO_VPN`，关闭应用管控不会刷新 |
| 第 4 节「过渡期 off_route 刷屏」已修复 | **部分不成立** | 抑制窗口只在界面操作路径设置；看门狗自身的线路切换与自愈重载不经过该路径 |

### 6.2 Alert #185 的真实原因（已实测复现）

Mihomo 在处理 `PUT /configs`（配置重载）期间会暂停响应 REST 控制接口。此时若有测速请求到达，内核返回 **HTTP 504 `{"message":"Timeout"}`**，与线路真正不通时的返回完全相同。

实测：单独发起测速约 0.9 s 返回；与一次配置重载同时发起时，测速返回 `504`，耗时 5.0 s。

RouteGuard 中以下路径都会触发重载：切换应用管控、刷新规则、看门狗自愈。看门狗每 5 s 巡检一次、每 30 s 测速一次，两者一旦撞上，这次测速就被计为「失败」。连续 3 次即进入 `lineDownBlocked`，把所有受管应用切到 `REJECT`。这就是 #185（以及历史上另外 7 条同类告警）的来源。

附带问题：`ClashAPIClient` 的请求超时为 4 s，而测速给内核的超时是 5 s。线路较慢但可用时，请求会先在客户端超时，同样被计为失败。

### 6.3 本轮修改

| 修改 | 文件 | 验证方式 |
| :--- | :--- | :--- |
| 重载进行中及结束后 6 s 内不发起测速；测速途中若发生重载则丢弃该次结果 | `WatchdogService.swift`、`AppCoordinator.swift` | 单测。移除该保护后测试失败并复现 `outbound_fallback` 告警；恢复后通过 |
| 测速请求超时改为「内核超时 + 3 s」，Unix Socket 路径同样生效 | `ClashAPIClient.swift` | 单测（模拟 4.5 s 才返回的内核） |
| 自愈重载时若尚未安装持久化脚本，则安装到 `profiles/Script.js` | `ClashVergeConfigPatcher.swift` | 单测（临时目录） |
| 清理旧版本残留在 `clash-verge.yaml` 中的 `prepend-rules` 块 | `ClashVergeConfigPatcher.swift` | 单测 |
| 应用管控关闭、总开关关闭、离开阻断时都刷新系统 DNS 缓存 | `GuardianDaemon.swift`、`GuardianDecisionEngine.swift` | 判定函数有单测；守护进程实际刷新行为**未经运行验证** |
| 流量巡检在看门狗重载期间同样抑制 `off_route` 告警 | `AppCoordinator.swift` | **仅编译通过，无单测** |
| FlClash 修复时把空的 `proxy-server-nameserver: []` 填充为可用 DNS | `FlClashConfigPatcher.swift` | 单测 |

测试结果：`./scripts/test.sh` 通过，**55 项测试、9 个套件**（原 44 项，新增 11 项）。`./scripts/build-app.sh` 构建并签名成功。

### 6.4 未修改但需要知晓的事项

1. **`0.0.0.0/8` 不经过 TUN。** 实测路由表中 TUN 只覆盖 `1.0.0.0` 至 `255.255.255.255`；`0.0.0.1`–`0.255.255.255` 走物理网卡 `en0`，不经过任何 Clash 规则。该网段为保留地址，正常流量不会使用，因此未改动。但「TUN 接管全部流量」的说法并不准确。
2. **`rule_missing` 告警与 Clash Verge 重启无对应关系。** 12:41、13:16、13:33 三次规则丢失时 Clash Verge 均未重启（当日仅 01:14–01:27 与 11:11 启动过）。规则丢失由 Clash Verge 自身重新生成运行配置引起，这正是需要持久化脚本的原因。
3. **7897 端口被 `com.vortex.helpe` 占用**，Clash Verge 因此改用 7900。与 RouteGuard 无关。
4. **复查时对运行中的内核做过的操作**：多次测速查询，以及两次内容不变的配置重载。重载会清空内核记录的 `US-Oregon-WG` 延迟历史，Clash Verge 面板中的延迟数值会重新测量，无其他影响。

### 6.5 尚未验证的部分

- 新版守护进程的 DNS 刷新逻辑需要管理员权限才能运行，本轮**没有实际启动**新版应用做端到端验证。
- 持久化脚本能否在 Clash Verge 重新生成配置后保留受管规则，只验证了文件被正确写入，**没有在 Clash Verge 中实际重启验证**。
- 上述两项建议在 Clash Verge 开启的状态下实测：切换一次应用管控，然后重启 Clash Verge，确认规则仍在、应用能正常联网。

---

## 7. 2026-12-03 第二轮：开关 VPN 时的直连问题

### 7.1 现象与实测证据

用户反馈两点：开关 Clash Verge 的 VPN 检测不到；开关 VPN 时出现直连，要求受管应用绝不直连。

从守护进程日志统计（受管应用 = Google Chrome）：

| 场景 | 走 DIRECT（泄漏） | 走 REJECT（已拦） |
| :--- | :--- | :--- |
| 稳定阻断期（内核未重启，16:46:35–16:47:35） | 156 | 37 |

- 约 **80%** 的受管应用连接在阻断状态下被放行到直连。原因是内置内核靠 `PROCESS-PATH-REGEX` 识别进程，macOS 上该识别对部分 TCP/UDP/QUIC 套接字会失败，失败连接落到最后的 `MATCH,DIRECT`。
- 当日内置内核 **重启 63 次**（含 3 次 HTTP 401 端口冲突）。每次重启都有数秒没有任何规则，期间全部直连，对应“开关 VPN 时出现直连”。
- 状态切换存在明显滞后（曾出现 28 秒才从 BLOCKING 切到 YIELDED），原因是旧逻辑要求“规则校验通过”才算 VPN 已连接；规则未就绪时一直停在阻断态，表现为“检测不到开关”。

### 7.2 修改

| 修改 | 说明 |
| :--- | :--- |
| 内置阻断改为**严格模式（fail-closed）** | 规则末尾由 `MATCH,DIRECT` 改为 `MATCH,REJECT`；在它之前只放行：Clash/Verge 客户端（按路径与进程名）、`mDNSResponder` 与 `configd`（DNS/网络配置）、以及开启时的局域网。这样即使进程识别失败，受管应用也只会被 REJECT，不可能直连。代价：VPN 关闭期间**未受管应用也会断网**。 |
| 减少内核重启 | 仅在启用集/总开关/线路/局域网真正变化时刷新规则与关闭连接；普通配置同步不再触发整条重载。 |
| 重载失败不重启进程 | `enableGuardianTUN` 对非 401 的瞬时重载失败改为重试，而非杀进程重启（每次重启都有无规则窗口）。 |
| 降低守护被误判死亡 | IPC 读超时由 3 秒提高到 10 秒，避免守护繁忙时被判超时并重启（这是 401 风暴来源之一）。 |
| 配置同步不再强制全量核对路由 | `applyUpdatedConfig` 只在相关字段变化时 `forceRouteVerify: true`，减少日志与路由抖动。 |
| 规则文件按需写入 | 内容不变不重写，避免频繁覆盖运行中的规则文件。 |
| 界面文案同步 | 说明严格模式的代价（VPN 关闭时其他应用也断网）。 |

### 7.3 验证

- `./scripts/test.sh`：55 项通过（含更新后的守护配置断言：必须包含 `MATCH,REJECT`、不得含 `MATCH,DIRECT`、包含各放行规则）。
- 生成的严格配置已用内置 `mihomo -t` 校验通过（`PROCESS-NAME` 与 `MATCH,REJECT` 均合法）。
- **未做**：因需要中断用户 VPN 且涉及 root 守护，未实测“开关 Clash Verge TUN”的端到端行为；需安装新版并更新内置守护后由用户实测。

### 7.4 使用要求

- 严格模式依赖新版内置守护：需在应用内点击「立即更新内置保护」并授权，否则旧守护仍是 `MATCH,DIRECT`。
- VPN 关闭期间，未受管应用也会断网（这是“受管应用绝不直连”的代价）。可在设置中撤销内置保护以恢复原行为。

### 7.5 修订（以本节为准）：改为“按路径+进程名识别”，保留其他应用正常上网

7.2 的严格模式会让未受管应用在 VPN 关闭时也断网，用户要求其他应用正常使用，故调整：

- 内置阻断的回退规则恢复为 `MATCH,DIRECT`，未受管应用照常上网。
- 为每个受管应用在规则集中同时生成两条匹配：`PROCESS-PATH-REGEX` 与 `PROCESS-NAME-REGEX,^<应用名>( |$)`。日志证据表明被放行的连接其实已解析出进程名、只是路径未解析，因此增加进程名匹配可覆盖原先约 80% 的漏网连接。
- 其余防抖/防重启改动（减少整条重载、重载失败重试、IPC 超时 10 秒、按需写文件）保留。

代价与边界：这依赖 macOS 的进程识别，绝大多数情况按名字即可命中；但若某连接连进程名都无法解析，仍会落到 `MATCH,DIRECT`。要做到数学意义上的绝对保证，需要具备 per-app 过滤能力的 Network Extension（需开发者签名/系统扩展授权），本工具（ad-hoc 签名、无系统扩展）无法做到。当前方案是在“其他应用正常上网”的前提下能做到的最高可靠性。

### 7.6 “线路已断”反复误报的根因与修复

用户反馈经常出现“我连接的线路已断”。核对 17:24:02 的 `outbound_fallback` 告警时，线路本身完全正常（连续 10 次 `/proxies/US-Oregon-WG/delay` 均 200）。

根因：旧逻辑“连续 3 次测速失败即对所有受管应用断网”。开关 Clash Verge 的 VPN 时，内核会重载、WireGuard 需重新握手，这几秒的测速必然超时，累计 3 次就误判为“线路不可用”。而 `US-Oregon-WG` 是**直连 WireGuard 叶子出站，没有回退到 DIRECT 的可能**，所以“测速失败就断网”对防泄漏没有作用，只会制造误报和误断。

修复：`shouldAutoBlock` 只在**出站不是直连叶子**（即可回退的策略组，存在泄漏风险）时才断网；单纯测速失败不再断网，仅在内核连通性检查里显示“测速超时”提示。这样“线路已断”只会在出站被改成可回退策略组时出现。

对应单测：`testDelayFailuresAloneDoNotCutTheLine`（8 次连续失败不断线）与 `testFallbackCapableOutboundBlocks`（出站为选择器组时断网）。
