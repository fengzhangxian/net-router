# Net Router

Windows 双线路路由管理工具，基于 Go 与 MyGo，提供暗色界面、托盘运行和登录后自动应用方案。

## 功能

- 选择主有线与备用无线网卡，设置自定义名称。
- 按程序、域名、IPv4 或 CIDR 分流；可从窗口识别程序名。
- 订阅更新与配置合并，通过 FlClash Controller 应用生成的运行配置。
- 独立 DNS 设置：按线路自动获取或手动填写解析服务器。
- 路由分析、活动连接筛选及动态图示。
- 配置备份、导出与恢复；路由变更保留恢复记录。
- 实验性自动回退：无线或代理不可用时临时使用主线路，恢复后切回已保存方案。
- 可选有线出口保护，关闭选定物理有线网卡的 IPv4 转发以处理 TUN 出站回环；关闭保护可恢复记录的原值。

## 安装与使用

在本私有仓库的 Releases 页面下载 Windows amd64 安装程序。安装后选择网卡，配置订阅地址或本地 YAML，并填写 FlClash Controller 地址与密钥（也支持读取本机 Controller 设置）。保存并应用方案。

修改 Windows 路由、网卡参数和注册自动应用任务需要管理员权限。启用开机应用后，登录 Windows 约 20 秒启动到托盘并应用保存的方案；主窗口默认不弹出。

DNS 可在独立菜单中配置。常见设置是直连使用主线路 DNS、代理节点使用无线线路 DNS；具体地址由用户或网卡配置提供。自动回退和出口保护均可在界面关闭。

Net Router 只管理自己的配置目录，通过公开 Controller 接口加载配置，不修改 FlClash 程序、内部节点或订阅文件。当前版本要求订阅中包含展开的 `proxies` 节点列表，暂不支持直接使用动态 `proxy-providers`。

## 数据与备份

安装版默认数据目录为 `%APPDATA%\Net Router`。源码目录构建时可能使用工程下的 `data` 目录。卸载或迁移前建议在界面导出配置备份。

配置和备份可能包含订阅地址、Controller 密钥等敏感信息。仓库只包含源码与资源，不包含用户配置、节点 YAML、诊断日志或本机网络记录。

## 构建与检查

当前工具链：Go 1.27.3、MyGo 0.7.4。Windows amd64 为当前发行目标。

```powershell
go test -count=1 ./...
go run github.com/egoist/mygo/cmd/mygo vet .
go run github.com/egoist/mygo/cmd/mygo build -o installer-dist .
```

MyGo 构建会生成应用 EXE 和 NSIS 安装程序。发行附件附带 SHA-256 校验文件。

自动化测试覆盖配置迁移、DNS、应用状态核验、订阅缓存隔离、路由与配置恢复等路径。真实重启、休眠唤醒和 UDP 长期压力场景需在目标环境验证。
