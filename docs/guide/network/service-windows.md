# 安装为 Windows 任务计划与服务

在 Windows 上实现开机自启，推荐使用内置 `acktierd service install` 注册为原生 Windows 服务，或通过系统**任务计划程序（Task Scheduler）**配置启动任务。

## 方式一：使用内置 Windows 服务命令（推荐用于节点）

在**以管理员身份运行**的 PowerShell 中执行（如果已在前台完成入网验证，可用 `--import-enrollment` 直接迁移已验证状态）：

```powershell
& "C:\Program Files\AckTier\acktierd.exe" service install `
  --server https://203.0.113.10:15662 `
  --owner-trust C:\AckTier\trust.json
```

查看运行状态与日志文件路径：

```powershell
& "C:\Program Files\AckTier\acktierd.exe" service status
```

## 方式二：使用 Windows 任务计划程序（适用于节点或中心）

如果你希望以特定账号、显式环境变量或自定义参数运行 `acktierd.exe` 或 `acktier-server.exe`：

1. 打开 **任务计划程序（Task Scheduler）** → 点击右侧 **创建任务（Create Task）**。
2. **常规（General）**：
   - 选择 **不管用户是否登录都要运行（Run whether user is logged on or not）**。
   - **节点守护进程（`acktierd.exe`）**：务必勾选 **使用最高权限运行（Run with highest privileges）**，并使用最初执行入网的同一管理员账号。
   - **中心服务器（`acktier-server.exe`）**：使用常规部署账号即可（无需系统最高权限，但需保证对 `-data` 目录有读写权限）。
3. **触发器（Triggers）**：新建触发器，选择 **启动时（At startup）**。
4. **操作（Actions）**：
   - 程序或脚本：填写可执行文件的**完整绝对路径**（例如 `C:\Program Files\AckTier\acktierd.exe`）。
   - 添加参数：填写经前台验证无误的绝对路径参数，例如：
     ```text
     -tun os -state "C:\ProgramData\AckTier\node\private\state.json" -owner-trust "C:\AckTier\trust.json" -server https://203.0.113.10:15662
     ```
   - 起始于（Start in）：填写可执行文件所在目录（确保 `acktierd.exe` 能加载同目录的 `wintun.dll`）。
5. 保存任务后，可右键 **运行** 进行验证，检查 **上次运行结果（Last Run Result）** 并执行 `acktierd status` 确认状态。

---

[← 返回中文专题文档目录](../../README.md)
