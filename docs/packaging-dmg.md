# RouteGuard 打包与 DMG 分发指南

## 1. 本地构建 `.app` 与 `.dmg`

```bash
# 构建 RouteGuard.app 并生成压缩 DMG（默认 ad-hoc 签名）
./scripts/build-dmg.sh

# 若已先执行 ./scripts/build-app.sh，可跳过编译直接封包
./scripts/build-dmg.sh --skip-build
```

产物位于 `dist/` 目录：
- `dist/RouteGuard.app`
- `dist/RouteGuard-<version>-<arch>.dmg`
- `dist/RouteGuard-<version>-<arch>.dmg.sha256`

### 可选环境变量

| 变量 | 说明 | 默认值 |
| --- | --- | --- |
| `APP_VERSION` | `CFBundleShortVersionString` 与 DMG 版本号 | `0.1.0` |
| `APP_BUILD` | `CFBundleVersion` | `1` |
| `SWIFT_ARCHS` | 编译架构（如 `"arm64 x86_64"` 构建通用二进制） | 本机默认架构 |
| `MIHOMO_BIN` | 指定要打包进 `Contents/Helpers/mihomo` 的二进制路径 | 自动搜索本机 Clash Verge / Homebrew |
| `CODESIGN_IDENTITY` | 代码签名证书（如 `"Developer ID Application: ..."`） | `-`（ad-hoc 本地签名） |
| `NOTARY_PROFILE` | `xcrun notarytool` 钥匙串配置名（公证并 staple） | 空（不公证） |

## 2. 使用 Developer ID 签名与公证（正式分发）

```bash
APP_VERSION=0.1.0 \
APP_BUILD=1 \
SWIFT_ARCHS="arm64 x86_64" \
MIHOMO_BIN="/path/to/universal-or-matching-mihomo" \
CODESIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" \
NOTARY_PROFILE="RouteGuardNotary" \
./scripts/build-dmg.sh
```

说明：
- `build-app.sh` 采用推荐的**由内而外**签名顺序（先签 `Contents/Helpers/*`，最后签 `RouteGuard.app` 并附带 `packaging/RouteGuard.entitlements` 与 `--options runtime`）。
- 用户从 DMG 拖入 `/Applications` 后首次运行：
  - **基础功能（应用分流、规则热更新、流量统计、旁路检测）无需任何管理员权限或系统弹窗**。
  - 仅在用户主动点击「启用内置断网保护」时，才弹出一次 macOS 管理员授权用于设置 `RouteGuardDaemon` 的 `setuid` 权限；且随时可在设置中点击「撤销授权」清除。
  - 系统通知采用延迟按需授权（仅在首次产生通知时请求），FlClash / Clash Verge 用户的密钥直接从本地客户端配置同步，不额外触发 Keychain 弹窗。
  - 若用户在 `/Volumes/...`（DMG 挂载目录）或 macOS App Translocation 临时路径中直接打开，应用会在主界面建议拖入「应用程序」文件夹：这些位置在重启后不存在，因此仅「开机自动启动」会被阻止；应用分流、规则热更新、流量统计与内置断网保护均可直接使用。
  - 直接双击构建产物 `dist/RouteGuard.app` 与上述两种情况不同：`dist/` 是普通目录，所有功能（含内置断网保护与开机自启）均可直接使用，无需拖入「应用程序」。

## 3. 关于内置 `mihomo` 的分发注意事项

- 若构建通用二进制（`arm64 x86_64`），请确保 `MIHOMO_BIN` 指向对应架构（或 `lipo` 合并后的通用二进制）；`build-app.sh` 会在检测到架构缺失时发出告警。
- `mihomo` 采用 GPL-3.0 开源协议，若对外公开发布包含内置 `mihomo` 的 DMG，请按 GPL-3.0 要求附带许可证与对应版本源码获取方式。
