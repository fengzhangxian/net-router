# Net Router 工程结构

## 目标与范围

本次调整将根目录的 Go 文件迁移到有职责边界的包。程序名称、版本、命令行参数、用户数据路径、Controller 交互与网络策略保持兼容；本次不重写已验证的分流实现。

## 包与依赖

| 包 | 职责 | 项目内依赖 |
|---|---|---|
| `cmd/net-router` | 薄入口，调用 `app.Run()` | `internal/app` |
| `cmd/icon` | 从 SVG 生成应用和托盘 PNG | 无 |
| `internal/app` | 窗口、页面、托盘、应用协调；配置、DNS、订阅、Controller、备份恢复与分流策略 | `internal/network`、`internal/storage`、`internal/logging`、`assets` |
| `internal/network` | 网卡/路由数据模型、优先级规划、路由校验、Windows 原生网络调用 | 无 |
| `internal/storage` | 原子写入、写入同步、私有权限和 Windows 替换 | 无 |
| `internal/logging` | 运行日志及 URL 脱敏 | 无 |
| `assets` | 编译时嵌入 SVG 与 PNG | 无 |

底层包不依赖桌面界面，包之间无循环依赖。`internal/app` 仍包含已有配置与分流业务，避免仅为目录分类大量导出私有辅助函数、制造反向依赖。后续如拆分订阅或 Controller，应先定义稳定的数据模型与接口。

## 测试与构建

测试文件与实现相邻。现有应用测试继续覆盖网络规划与存储调用边界。统一从仓库根执行：

```powershell
go test -count=1 ./...
go run github.com/egoist/mygo/cmd/mygo vet .
go run github.com/egoist/mygo/cmd/mygo build -o installer-dist .
```

`mygo.json` 的 `main` 指向 `./cmd/net-router`。资源由 `assets/embed.go` 嵌入，图标工具仍从根目录读取 `assets`。安装后仍使用 `%APPDATA%\Net Router`；工程目录下运行时的数据目录探测逻辑保持原样。

## 版本与本机文件

本次为主分支结构调整，不修改已发布 `v0.3.0` 标签或发行附件。`.gitignore` 按源码目录放行，持续排除订阅、凭据、诊断数据、工具链、第三方源码副本和构建产物。
