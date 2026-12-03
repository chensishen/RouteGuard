# RouteGuard 线路卫士

macOS 应用：强制选定的应用走指定的 WireGuard / 专属线路，并在 VPN 关闭或异常时阻断这些应用，避免它们走本地直连而暴露真实 IP。

## 功能

- 按应用分流：选定应用的流量强制走指定出站（WireGuard 专属线路）。
- 防泄漏：VPN 关闭、内核退出或规则失效时，阻断受管应用，不冻结、不关应用。
- 内置断网守护：无须安装后台服务，随应用启停；仅在首次授权内置守护时需要一次管理员权限。
- 兼容 Clash Verge Rev 与 FlClash 控制接口（含 Service 模式 Unix Socket）。
- 规则自愈与持久化：Clash Verge 重新生成配置后自动恢复置顶规则。
- 流量统计、旁路直连巡检、出口 IP 探测、健康巡检与告警。

## 环境要求

- macOS 14 及以上（Apple Silicon 构建）
- Swift 6 工具链
- 本机已安装 Clash Verge Rev 或 FlClash

## 构建

```bash
# 编译并运行测试
./scripts/test.sh

# 组装并签名 .app（默认 ad-hoc 签名）
./scripts/build-app.sh

# 打包压缩 DMG
./scripts/build-dmg.sh --skip-build
```

产物位于 `dist/`。

## 使用

1. 打开 `RouteGuard.app`，从菜单栏图标进入主面板。
2. 在「设置」中自动读取 Clash 内核地址，并选择专属线路出站。
3. 添加需要管控的应用。
4. 若使用内置断网保护，首次需点击「启用内置断网保护」并授权一次管理员权限。

## 目录结构

- `Sources/RouteGuard`：SwiftUI 界面与应用协调
- `Sources/RouteGuardCore`：Clash 接入、规则生成/补丁、看门狗、告警、存储
- `Sources/RouteGuardDaemon`：内置断网守护进程（setuid helper）
- `Sources/EgressProbe`：出口 IP 探测工具
- `Tests/RouteGuardTests`：单元测试（Swift Testing）
- `scripts/`：构建与打包脚本
- `docs/`：问题排查与打包文档

## 说明与限制

- 受管应用的识别同时使用进程路径与进程名。macOS 上进程识别并非绝对可靠；在此前提下已尽量提高拦截率，但无法做到数学意义上的 100% 保证。需要绝对保证时，应使用具备按应用过滤能力的 Network Extension（需开发者签名与系统扩展授权）。
- 本工具用于个人合法合规的网络流量管理，请遵守当地法律法规与服务条款。
