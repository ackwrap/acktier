# 桌面与移动端 App（Flutter）

位于仓库 `apps/acktier/` 的原生 Flutter 应用，为 **Windows、macOS、Linux、Android 与 iOS** 五大平台提供统一视觉与交互体验（宽屏顶部导航、窄屏底部导航）。

## 主要连接与控制模式

### 1. 中心管理（Desktop & Mobile）

- 输入中心的 Web 管理台地址（`-admin-listen`）与管理员密码即可直接管理网络（回环以外请务必使用 HTTPS；App 不持久化管理员密码）。
- **中心托管模式**：支持初始化、总览、入网审批、生成入网码/一键邀请、编辑并发布 ACL 草稿与审计查看。
- **可信节点模式**：中心管理视角自动呈现只读总览与审计状态。

### 2. 可信节点配对与本地签发（Desktop & Mobile）

- 在准备作为签名权威的设备上打开 **Config → Pair this node**（或在中心初始化时直接选择 **Pair on this device**）。
- App 自动携带节点控制地址与配对码，在设备私密目录生成 Ed25519 签名密钥并登记本地节点，同时解锁 **Policy and ACL** 面板：
  - 支持将入网请求保存为草稿或一步完成 **Approve & publish now**。
  - 支持签发入网申请码或一键粘贴客户端邀请文本、导出/复制 `trust.json`、监控租约过期时间并一键续签策略。

### 3. 本地守护进程接入（Windows / macOS / Linux 桌面端）

- 支持 **Join network** 或点击 **Paste invite** 一步填入控制 URL、入网码与 `trust.json`（新版中心托管入网码会自动内嵌信任信息；独立入网码支持拖放、选择或从剪贴板粘贴 `trust.json`）。
- 等待审批期间会清晰展示本机分段公钥供带外核验，并在后台自动轮询审批结果（审批通过后可自动拉起 `acktierd`）。
- 提供系统托盘图标：实时显示连接状态、一键复制虚拟 IP 以及启停守护进程。再次启动 App 会唤醒已隐藏到托盘的窗口。

### 4. 移动端 VPN 驾驶舱（Android & iOS）

- 底部导航包含 **Overview（总览）**、**Nodes（节点）**、**Diagnostics（诊断）**、**Config（配置）**（配对为可信节点后额外显示 **Policy**）。
- 填入邀请信息或控制地址/入网码后点击 **Connect VPN**：
  - 实时查看对端节点、直连/中继路径、RTT 与流量；
  - 内置对端 **Ping**、**NetCheck**、**MagicDNS** 查询与 **Roam refresh**（网络切换刷新）；
  - 移动端默认仅路由虚拟网段与已批准子网，不接管系统默认出口也不篡改系统 DNS；支持深浅主题与中英文持久切换。

## 本地开发与构建

需要 **Flutter 3.50.1 stable（Dart 3.14）** 或兼容的更新版本。在 `apps/acktier/` 目录执行：

```sh
flutter pub get
flutter analyze
flutter test
flutter run -d windows   # 可替换为 linux、macos 或 flutter devices 列出的设备 ID
```

- **Windows**：需安装 Visual Studio Build Tools（C++ 工具链、CMake 与 Windows SDK）。
- **Linux**：需 Clang、CMake、Ninja、pkg-config、GTK 3、X11、Xi；桌面面板需支持 StatusNotifierItem（GNOME 需 AppIndicator 扩展）以显示托盘图标。
- **Android APK**：构建时自动通过 Android NDK 编译嵌入式 Go 核心（需在 `PATH` 中准备 Go 1.27.4+；可通过 `ORG_GRADLE_PROJECT_ackTierNdkVersion` 指定已安装的 NDK 版本）。
- **iOS**：要求 iOS 15+，同时为 `Runner` 与 `PacketTunnel` 扩展编译 Go 核心（需 Xcode 与 Go 1.27.4+，配置同一开发者团队及 Network Extensions / App Groups 权限）。

---

[← 返回中文专题文档目录](../../README.md)
