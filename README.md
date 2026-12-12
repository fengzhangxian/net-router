# Net Router

[![License: MIT](https://img.shields.io/badge/License-MIT-teal.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/fengzhangxian/net-router?color=0ea5e9)](https://github.com/fengzhangxian/net-router/releases)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20macOS-blue.svg)](#安装与更新)

跨平台智能网络路由管理工具（支持 **Windows amd64** 与 **macOS Apple Silicon / Intel**），基于 Go 与 [MyGo](https://github.com/egoist/mygo) 构建。支持单网卡与双网卡自动识别、可视化网络拓扑与拖拽分流、多 VPN 隧道共存、可选兼容 Clash/Mihomo 代理内核联动、独立 DNS 与出口保护，以及内置 GitHub 一键更新。

## 核心特性

- **智能环境识别与自适应策略**：按 Windows 网卡类型与实时路由自动识别单网卡（台式机仅有线/仅无线）、双网卡（笔记本有线 + 无线、双有线工作站）及代理内核状态，插拔网线、扩展坞或开关代理 TUN 时自动切换，无需手工干预。
- **单/双网卡原生支持，代理内核可选解耦**：无需强制安装 FlClash 或其他 Clash/Mihomo 客户端即可作为纯 Windows 系统路由工具使用；检测到本机代理内核在线时自动联动，自动识别本机代理配置源与控制器凭据。
- **VPN 与云内网无缝共存**：生成的代理运行配置默认采用真实 IP 模式（`dns.enhanced-mode: redir-host`）+ 流量嗅探（HTTP/TLS/QUIC），自动排除所有在线局域网段、活跃 VPN 隧道推送路由（OpenVPN / WireGuard 等）及 VPN 内部 DNS，彻底避免私网与云内网域名被 `fake-ip` 劫持超时。
- **按程序、域名、IP/CIDR 精细分流**：网卡分组看板可视化拖拽分配出口；重装驱动或跨机迁移后按唯一网卡名自动修复旧绑定；支持断线暂停访问（WFP 防火墙放行已绑定网卡）、回退默认出口或切换备用网卡。
- **独立 DNS 与出口保护**：按线路自动获取或手动配置 IPv4 / DoH / DoT / TCP DNS；支持 IPv6 出口保护、有线 IPv4 转发保护与受管 DNS 核验。
- **路由分析、网络诊断与配置历史**：实时连接筛选与路径查询、线路/网关/DNS/MTU/测速诊断、草稿预览与统一应用、配置快照历史与备份恢复。
- **应用内 GitHub 检测与一键更新**：在「关于」页面检查 GitHub Releases 最新版本、查看更新说明，下载前自动校验 `SHA256SUMS.txt` 并根据安装版/便携版自动完成升级。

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
  app/               桌面界面、路由编排、代理联动、自动更新与回归测试
  network/           网卡/路由模型与 Windows 网络 API
  storage/           私有文件原子写入与 Windows 文件替换
  logging/           运行日志与凭据脱敏
assets/              应用图标、托盘资源与 NSIS 安装脚本片段
docs/                架构说明文档
mygo.json            应用标识与构建配置
```

更多实现边界与设计细节见 [docs/architecture.md](docs/architecture.md) 与 [CHANGELOG.md](CHANGELOG.md)。

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。
