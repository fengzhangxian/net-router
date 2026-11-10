# Net Router

Windows 双线路路由管理工具，基于 Go 与 MyGo，提供暗色界面、托盘运行和登录后自动应用方案。

## 功能

- 选择主有线与备用无线网卡，设置自定义名称；应用前可查看路由、跃点、DNS、出口保护和配置哈希差异。
- 按程序路径、签名发布者、域名、IPv4 或 CIDR 分流；程序路径和 SHA-256 在保存与生成配置时校验。
- 订阅更新与配置合并，通过 FlClash Controller 应用生成的运行配置。
- 独立 DNS 设置：按线路自动获取或手动填写解析服务器。
- 路由分析、活动连接筛选及动态图示。
- 配置备份、导出与恢复；路由变更保留恢复记录。
- 网络诊断：检查线路、网关、DNS、IPv6 泄漏、fake-ip、FlClash 控制器及 VPN/TUN 冲突，支持规则模拟、路径测速和路径 MTU 探测。
- 可设置 TUN MTU 与协议栈；不提供 MSS clamp，因为当前 Mihomo TUN 配置没有对应参数。
- 实验性自动回退：无线或代理不可用时临时使用主线路，恢复后切回已保存方案。
- 仅无线临时模式：外出携带笔记本、没有网线或网线未取得默认网关时自动以 Wi-Fi 为主线路，节点、DNS 和专用路由随之切换到 Wi-Fi；有线恢复后重新设置线路优先级并回到已保存方案。主线路优先方案在此期间保持直连策略。其他网卡上的访问规则（如 VPN 网段）继续保留，两条线路都不可用时等待网络恢复。
- IPv6 出口保护（默认启用）：分流时移除物理网卡的 IPv6 默认路由，并禁止路由器通告重新安装，避免支持 IPv6 的程序绕过代理直连较慢的无线线路；关闭后恢复原默认路由和网卡设置。
- 可选有线出口保护，关闭选定物理有线网卡的 IPv4 转发以处理 TUN 出站回环；关闭保护可恢复记录的原值。

## 安装与使用

在本私有仓库的 Releases 页面下载 Windows amd64 安装程序。安装后选择网卡，配置订阅地址或本地 YAML，并填写 FlClash Controller 地址与密钥（也支持读取本机 Controller 设置）。保存并应用方案。

修改 Windows 路由、网卡参数和注册自动应用任务需要管理员权限。启用开机应用后，登录 Windows 约 20 秒启动到托盘并应用保存的方案；主窗口默认不弹出。

DNS 可在独立菜单中配置。常见设置是直连使用主线路 DNS、代理节点使用无线线路 DNS；具体地址由用户或网卡配置提供。回退 DNS 默认跟随当前承载流量的线路，更换网络后自动更新，也可改为手动固定值。自动回退和出口保护均可在界面关闭。智能分流默认启用 IPv6 出口保护，确需 IPv6 直连时可在设置中关闭并恢复原路由。

Net Router 只管理自己的配置目录，通过公开 Controller 接口加载配置，不修改 FlClash 程序、内部节点或订阅文件。0.4.0 支持 `proxies` 与 `proxy-providers`，可添加多个动态订阅或本地 YAML。按优先级合并，同名节点采用优先源，同名代理组合并成员；各源独立缓存，更新结果显示节点、代理组和规则的增删数量。订阅源未变更时可回滚上一版合并配置。

## 数据与备份

安装版默认数据目录为 `%APPDATA%\Net Router`。源码目录构建时可能使用工程下的 `data` 目录。卸载或迁移前建议在界面导出配置备份。

配置和备份可能包含订阅地址、Controller 密钥等敏感信息。仓库只包含源码与资源，不包含用户配置、节点 YAML、诊断日志或本机网络记录。

## 构建与检查

当前工具链：Go 1.27.3、MyGo 0.7.4。Windows amd64 为当前发行目标。

应用入口为 `cmd/net-router/main.go`，MyGo 从 `mygo.json` 中的 `main` 字段读取该入口。

```powershell
go test -count=1 ./...
go run github.com/egoist/mygo/cmd/mygo vet .
go run github.com/egoist/mygo/cmd/mygo build -o installer-dist .
```

直接启动源码可使用 `go run ./cmd/net-router`；生成图标使用 `go run ./cmd/icon`，两者都从工程根目录执行。

MyGo 构建会生成应用 EXE 和 NSIS 安装程序。发行附件附带 SHA-256 校验文件。

自动化测试覆盖配置迁移、DNS、应用状态核验、订阅缓存隔离、路由与配置恢复等路径。真实重启、休眠唤醒和 UDP 长期压力场景需在目标环境验证。

## 工程结构

```text
cmd/
  net-router/        应用入口
  icon/              图标生成工具
internal/
  app/               桌面界面、应用协调、配置与分流逻辑及相邻测试
  network/           网卡/路由模型、规划与 Windows 网络 API
  storage/           私有文件原子写入与 Windows 文件替换
  logging/           运行日志与地址脱敏
assets/              嵌入式图标、Logo、托盘资源
docs/                架构说明
mygo.json            应用标识与构建入口
go.mod / go.sum      依赖定义
```

详细边界见 [架构说明](docs/architecture.md)。`data`、`diagnostics`、`work` 和构建输出仅留在本机，不进入仓库。
