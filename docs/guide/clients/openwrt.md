# OpenWrt 路由器（`luci-app-acktier`）

`apps/openwrt/` 提供了专为 OpenWrt 路由器打造的 **`luci-app-acktier`**（基于 Shadow DOM LuCI 壳 + Vue 3 Cyber-Mesh Cockpit），所有组件与依赖均采用 Apache-2.0 / MIT 协议。

## 核心界面与安全桥接架构

### 功能面板

- **MeshTopologyCanvas**：动态全息拓扑雷达、多跳弧线与实时 Ping 激光指示。
- **PeerMatrixTable**：对端链路状态表与 Dijkstra 多跳转发链展示。
- **NetCheckLab**：NAT 类型、STUN 映射、UPnP 诊断与 MagicDNS 查询实验室。
- **ConfigStudio**：UCI 配置、procd 服务、四协议监听端口与 `nftables` 子网转发配置台。
- **LogConsole & OverviewKpiRow**：彩色实时 `logread` 日志台与吞吐/延迟 KPI 遥测。

### 为什么采用 `rpcd` / `ubus` 桥接？

`acktierd` 的本地控制接口（`127.0.0.1:41920`）会严格拒绝携带浏览器 `Origin` 或 `Sec-Fetch-Site` 头的请求，并要求读取属主专享（`0600`）的 Bearer Token 文件。因此 `luci-app-acktier` 通过 `/usr/libexec/rpcd/acktier` 在路由器服务端完成桥接：

1. 直接复用 LuCI 原生登录态与 ACL，无需对外开放任何额外管理端口。
2. 由服务端脚本读取路由器本机 `0600` Token 文件并向 `127.0.0.1:41920` 发起请求。
3. 统一托管 `procd`（`/etc/init.d/acktier`）、UCI（`/etc/config/acktier`）、`owner-trust.json` 与 `logread` 日志。

## 构建与部署到 OpenWrt 路由器

### 1. 编译 LuCI 前端静态资源

```sh
cd apps/openwrt/frontend
npm install
npm run build
```

编译产物会输出到 `luci-app-acktier/htdocs/luci-static/resources/acktier/`。LuCI 通过 `manifest.json` 读取按内容生成文件名的 JS 和 CSS 资源。

### 2. 交叉编译路由器架构的 `acktierd`

以 ARM64 路由器为例（按路由器实际芯片替换为 `amd64` / `arm` / `mipsle` 等）：

```sh
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o acktierd ./cmd/acktierd
```

### 3. 安装至路由器

1. 将编译得到的 `acktierd` 上传至路由器 `/usr/bin/acktierd` 并赋予可执行权限（`chmod +x /usr/bin/acktierd`）。
2. 将 `apps/openwrt/luci-app-acktier/root/*` 复制到路由器根目录 `/`，将 `apps/openwrt/luci-app-acktier/htdocs/*` 复制到 `/www/`。
3. 确保服务与桥接脚本可执行并重启 `rpcd`：
   ```sh
   chmod +x /etc/init.d/acktier /usr/libexec/rpcd/acktier
   /etc/init.d/rpcd restart
   ```
4. 刷新 LuCI 页面，即可在 **服务（Services） → AckTier Mesh** 进入管理界面。

插件自动跟随 LuCI 当前的语言和明暗外观。中文显示为简体中文，其余未翻译的语言显示为英文。

概览的流量图只显示本机的组网流量，从页面开启后开始采样。链路质量使用实际延迟探测记录；没有样本时不显示估算曲线。

## 本地交互式模拟预览

无需真实路由器硬件，即可在本地启动全功能交互预览（包含模拟实时对端、多跳雷达与诊断工具）：

```sh
cd apps/openwrt/frontend
npm install
npm run dev
```

启动后浏览器打开 `http://127.0.0.1:5178` 即可体验。

---

[← 返回中文专题文档目录](../../README.md)
