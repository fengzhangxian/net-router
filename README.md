# Net Router

[![License: MIT](https://img.shields.io/badge/License-MIT-teal.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/fengzhangxian/net-router?color=0ea5e9)](https://github.com/fengzhangxian/net-router/releases)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20macOS-blue.svg)](#安装与更新)

跨平台智能网络路由管理工具（支持 **Windows amd64** 与 **macOS Apple Silicon / Intel**），基于 Go 与 [MyGo](https://github.com/egoist/mygo) 构建。支持高优先级 WinTUN 透明网关分流、多代理软件与多 VPN 隧道共存、可视化网络拓扑、实时网络监控与跨页拖拽快捷分流、四层异常退出自动还原保护，以及内置 GitHub 一键更新。

## 核心特性

- **高优先级透明网关（零侵入外部代理配置）**：内置 WinTUN `/1` 虚拟网卡与本地规则感知真 IP DNS（Windows NRPT + WFP 放行），无需改动任何代理软件配置文件或订阅，允许外部代理客户端同时保持 TUN 开启并由 Net Router 统一接管分流。
- **通用两级代理出口与多代理协同**：支持本地 SOCKS5/HTTP 代理地址与外部代理 TUN 网卡直转两级出口，不依赖特定厂商 API；多个代理软件同时开启 TUN 时可指定默认代理，也可在拓扑中按程序、域名或 IP/网段指向备用代理 TUN、VPN 或物理网卡。
- **实时网络监控与跨页拖拽分流**：基于 Windows 原生 ETW 与旁路 SNI 识别记录本机程序访问的域名与 IP；在实时监控与历史记录中可将任意程序、域名或 IP 直接拖至顶部「调整网络分流」传送门切到拓扑页投放，并支持右下角 10 秒倒计时一键撤销。
- **四层异常退出自动还原保护**：内核自动回收虚拟网卡路由与动态 WFP 过滤器，配合零开销看门狗进程、信号/异常恢复与 `RunOnce` 开机应急清理，崩溃、强杀或断电后自动清理 NRPT 并还原网络状态。
- **智能环境识别与多网卡自适应**：按系统网卡类型与实时路由自动识别单/双网卡、VPN 隧道与出口健康状态，支持主备切换、IPv6 出口保护、路径实测诊断、配置备份与一键更新。

## 安装与更新

前往 [GitHub Releases](https://github.com/fengzhangxian/net-router/releases) 下载对应平台的最新发行包：

- **Windows (amd64)**
  - `net-router-setup-<version>-amd64.exe`：Windows 安装程序（推荐）
  - `net-router-<version>-windows-amd64.exe`：免安装便携版
- **macOS (Apple Silicon / Intel)**
  - `net-router-<version>-darwin-arm64.dmg` / `net-router-<version>-darwin-arm64.zip`：Apple Silicon（M1–M4）
  - `net-router-<version>-darwin-amd64.dmg` / `net-router-<version>-darwin-amd64.zip`：Intel Mac
- `SHA256SUMS.txt`：SHA-256 校验清单

安装后可在软件左侧 **「关于」** 页面随时检查更新并一键升级。

> - **Windows**：程序声明 `requireAdministrator`，启动、安装与卸载时会请求管理员权限以维护路由表、网卡跃点与 WFP 防火墙保护规则。
> - **macOS**：首次运行未公证构建时，若 Gatekeeper 提示无法打开，可在「系统设置 → 隐私与安全性」中点击「仍要打开」或执行 `xattr -dr com.apple.quarantine "/Applications/Net Router.app"`；修改系统路由或网卡服务顺序时会通过系统弹窗请求管理员授权。

## 数据与备份

- **Windows**：`%APPDATA%\Net Router`
- **macOS**：`~/Library/Application Support/Net Router`
- 源码开发目录直接运行时使用工程下的 `data/` 目录（`build/release-*` 发行产物始终读取用户配置目录）
- 仓库仅包含源码与图标资源，不包含任何用户配置、订阅地址或本机日志

## 本地构建与测试

环境要求：Go `1.27+`、MyGo `v0.10.0`（纯 Go 无 cgo，可在任意平台交叉编译目标可执行文件与 `.app` 包；macOS 签名与 `.dmg` 镜像制作需在 macOS 上执行）。

```bash
# Windows（生成 .syso 图标与清单并构建安装包）
go generate ./cmd/net-router
go test -count=1 ./internal/...
go run github.com/egoist/mygo/cmd/mygo@v0.10.0 build -platform windows/amd64

# macOS（Apple Silicon 与 Intel）
go test -count=1 ./internal/...
go run github.com/egoist/mygo/cmd/mygo@v0.10.0 build -platform darwin/arm64,darwin/amd64
```

## 工程结构

```text
cmd/
  net-router/        应用入口
  icon/              图标资源生成工具
  winres/            Windows .syso 版本与清单生成工具
internal/
  app/               桌面界面、路由编排、跨页快捷分流、看门狗、自动更新与回归测试
  gateway/           WinTUN 高优先级透明网关、规则感知真 IP DNS、NRPT/WFP 与转发引擎
  netmon/            Windows 原生 ETW + 旁路 SNI 网络请求监控与历史持久化
  network/           网卡/路由模型与系统网络 API
  storage/           私有文件原子写入与 Windows 文件替换
  logging/           运行日志与凭据脱敏
assets/              应用图标、托盘资源与 NSIS 安装脚本片段
docs/                架构说明文档
mygo.json            应用标识与构建配置
```

更多实现边界与设计细节见 [docs/architecture.md](docs/architecture.md) 与 [CHANGELOG.md](CHANGELOG.md)。

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。
