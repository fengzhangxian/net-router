package app

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"time"

	"github.com/egoist/mygo/ui"
	"net-router/internal/logging"
)

type proxyCatalogUIState struct {
	Initialized    bool
	Scanning       bool
	CheckingAll    bool
	ShowMirrorOpts bool
	MirrorInput    string
	MirrorErr      string
	Items          []ProxyClientStatus
	ScannedAt      time.Time
	cancelsMu      sync.Mutex
	cancels        map[string]context.CancelFunc
}

func defaultProxyCatalogUIState() proxyCatalogUIState {
	items := make([]ProxyClientStatus, len(OpenSourceProxyCatalog))
	for i, spec := range OpenSourceProxyCatalog {
		items[i] = ProxyClientStatus{Spec: spec}
	}
	return proxyCatalogUIState{
		Items:   items,
		cancels: make(map[string]context.CancelFunc),
	}
}

func (a *App) activeProxyNodeTitle() string {
	name := resolveActiveProxyDisplayName(a.appSettings, a.envProbe.ExecutablePath)
	if name != "" {
		return "代理内核 (" + name + ")"
	}
	return "代理内核"
}

func (a *App) proxyCatalogIndex(id string) int {
	for i := range a.proxyCatalog.Items {
		if a.proxyCatalog.Items[i].Spec.ID == id {
			return i
		}
	}
	return -1
}

func (a *App) cancelAllProxyDownloads() {
	a.proxyCatalog.cancelsMu.Lock()
	defer a.proxyCatalog.cancelsMu.Unlock()
	for id, fn := range a.proxyCatalog.cancels {
		if fn != nil {
			fn()
		}
		delete(a.proxyCatalog.cancels, id)
	}
}

func (a *App) setProxyDownloadCancel(id string, fn context.CancelFunc) {
	a.proxyCatalog.cancelsMu.Lock()
	if a.proxyCatalog.cancels == nil {
		a.proxyCatalog.cancels = make(map[string]context.CancelFunc)
	}
	if prev := a.proxyCatalog.cancels[id]; prev != nil {
		prev()
	}
	if fn != nil {
		a.proxyCatalog.cancels[id] = fn
	} else {
		delete(a.proxyCatalog.cancels, id)
	}
	a.proxyCatalog.cancelsMu.Unlock()
}

func (a *App) cancelProxyClientDownload(id string) {
	a.setProxyDownloadCancel(id, nil)
	if idx := a.proxyCatalogIndex(id); idx >= 0 {
		a.proxyCatalog.Items[idx].Downloading = false
		a.proxyCatalog.Items[idx].StatusText = "已取消下载"
		a.proxyCatalog.Items[idx].ErrorText = ""
	}
}

// scanOpenSourceProxies detects installed/running status and local versions of
// all open-source proxy clients off the UI thread.
func (a *App) scanOpenSourceProxies(force bool) {
	if a.proxyCatalog.Scanning {
		return
	}
	if !force && a.proxyCatalog.Initialized && time.Since(a.proxyCatalog.ScannedAt) < 15*time.Second {
		return
	}
	a.proxyCatalog.Scanning = true
	dataRoot := a.engine.Store.Root
	settings := a.appSettings
	go func() {
		detected := detectInstalledProxyClients(dataRoot, settings)
		a.postUI(func() {
			a.proxyCatalog.Scanning = false
			a.proxyCatalog.Initialized = true
			a.proxyCatalog.ScannedAt = time.Now()
			for _, d := range detected {
				idx := a.proxyCatalogIndex(d.Spec.ID)
				if idx < 0 {
					a.proxyCatalog.Items = append(a.proxyCatalog.Items, d)
					continue
				}
				cur := &a.proxyCatalog.Items[idx]
				cur.Installed = d.Installed
				cur.Running = d.Running
				cur.ExecutablePath = d.ExecutablePath
				cur.InstalledVersion = d.InstalledVersion
				if cur.Checked && cur.LatestVersion != "" && cur.InstalledVersion != "" {
					cur.UpdateAvailable = compareSemVer(cur.LatestVersion, cur.InstalledVersion) > 0
				} else {
					cur.UpdateAvailable = false
				}
			}
		})
	}()
}

func (a *App) checkProxyClientUpdate(clientID string) {
	idx := a.proxyCatalogIndex(clientID)
	if idx < 0 || a.proxyCatalog.Items[idx].Checking || a.proxyCatalog.Items[idx].Downloading {
		return
	}
	spec := a.proxyCatalog.Items[idx].Spec
	installedVer := a.proxyCatalog.Items[idx].InstalledVersion
	a.proxyCatalog.Items[idx].Checking = true
	a.proxyCatalog.Items[idx].ErrorText = ""
	a.proxyCatalog.Items[idx].StatusText = "正在检查 GitHub 最新版本…"

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		res, err := checkProxyClientLatest(ctx, spec, installedVer, "")
		a.postUI(func() {
			i := a.proxyCatalogIndex(clientID)
			if i < 0 {
				return
			}
			cur := &a.proxyCatalog.Items[i]
			cur.Checking = false
			if err != nil {
				cur.ErrorText = err.Error()
				cur.StatusText = ""
				return
			}
			cur.Checked = true
			cur.LatestVersion = res.LatestVersion
			cur.TagName = res.TagName
			cur.ReleaseURL = res.ReleaseURL
			cur.AssetName = res.AssetName
			cur.AssetURL = res.AssetURL
			cur.AssetSize = res.AssetSize
			cur.ChecksumsURL = res.ChecksumsURL
			cur.IsPortableZip = res.IsPortableZip
			cur.CheckedAt = res.CheckedAt
			if cur.Installed && cur.InstalledVersion != "" {
				cur.UpdateAvailable = compareSemVer(cur.LatestVersion, cur.InstalledVersion) > 0
			} else {
				cur.UpdateAvailable = false
			}
			cur.ErrorText = ""
			switch {
			case !cur.Installed:
				cur.StatusText = ""
			case cur.UpdateAvailable:
				cur.StatusText = fmt.Sprintf("发现新版本：v%s → v%s（%s）", cur.InstalledVersion, cur.LatestVersion, cur.AssetName)
			case cur.InstalledVersion != "":
				if cur.ExecutablePath != "" {
					cur.StatusText = "已是最新 v" + cur.LatestVersion + " · " + cur.ExecutablePath
				} else {
					cur.StatusText = "已是最新 v" + cur.LatestVersion
				}
			default:
				cur.StatusText = ""
			}
		})
	}()
}

func (a *App) checkAllProxyClientUpdates() {
	if a.proxyCatalog.CheckingAll {
		return
	}
	a.proxyCatalog.CheckingAll = true
	for i := range a.proxyCatalog.Items {
		a.checkProxyClientUpdate(a.proxyCatalog.Items[i].Spec.ID)
	}
	go func() {
		time.Sleep(2 * time.Second)
		a.postUI(func() {
			a.proxyCatalog.CheckingAll = false
		})
	}()
}

func (a *App) downloadAndInstallProxyClient(clientID string) {
	idx := a.proxyCatalogIndex(clientID)
	if idx < 0 {
		return
	}
	cur := &a.proxyCatalog.Items[idx]
	if cur.Downloading || cur.Installing {
		return
	}
	spec := cur.Spec
	installedVer := cur.InstalledVersion
	assetURL := cur.AssetURL
	assetName := cur.AssetName
	checksumsURL := cur.ChecksumsURL
	assetSize := cur.AssetSize
	isZip := cur.IsPortableZip
	latestVer := cur.LatestVersion
	mirrorPrefix := a.appSettings.GitHubMirrorPrefix
	dataRoot := a.engine.Store.Root

	cur.Downloading = true
	cur.Downloaded = 0
	cur.Total = assetSize
	cur.ErrorText = ""
	cur.StatusText = "准备获取安装包…"

	ctx, cancel := context.WithCancel(context.Background())
	a.setProxyDownloadCancel(clientID, cancel)

	go func() {
		defer a.setProxyDownloadCancel(clientID, nil)

		if assetURL == "" || assetName == "" {
			res, err := checkProxyClientLatest(ctx, spec, installedVer, "")
			if err != nil {
				a.postUI(func() {
					if i := a.proxyCatalogIndex(clientID); i >= 0 {
						a.proxyCatalog.Items[i].Downloading = false
						a.proxyCatalog.Items[i].ErrorText = err.Error()
						a.proxyCatalog.Items[i].StatusText = ""
					}
				})
				return
			}
			assetURL = res.AssetURL
			assetName = res.AssetName
			checksumsURL = res.ChecksumsURL
			assetSize = res.AssetSize
			isZip = res.IsPortableZip
			latestVer = res.LatestVersion
			a.postUI(func() {
				if i := a.proxyCatalogIndex(clientID); i >= 0 {
					c := &a.proxyCatalog.Items[i]
					c.Checked = true
					c.LatestVersion = res.LatestVersion
					c.TagName = res.TagName
					c.ReleaseURL = res.ReleaseURL
					c.AssetName = res.AssetName
					c.AssetURL = res.AssetURL
					c.AssetSize = res.AssetSize
					c.ChecksumsURL = res.ChecksumsURL
					c.IsPortableZip = res.IsPortableZip
					c.Total = res.AssetSize
					c.StatusText = "开始下载 " + res.AssetName
				}
			})
		}

		dlDir := filepath.Join(managedProxyAppsRoot(dataRoot), "downloads", spec.ID)
		downloadedPath, err := downloadProxyReleaseFile(ctx, assetURL, checksumsURL, assetName, mirrorPrefix, dlDir, assetSize, func(done, total int64) {
			a.postUI(func() {
				if i := a.proxyCatalogIndex(clientID); i >= 0 {
					c := &a.proxyCatalog.Items[i]
					c.Downloaded = done
					c.Total = total
					if total > 0 {
						pct := int(done * 100 / total)
						c.StatusText = fmt.Sprintf("下载中 %d%%（%s / %s）", pct, formatByteSize(done), formatByteSize(total))
					} else {
						c.StatusText = fmt.Sprintf("下载中 %s", formatByteSize(done))
					}
				}
			})
		})
		if err != nil {
			a.postUI(func() {
				if i := a.proxyCatalogIndex(clientID); i >= 0 {
					c := &a.proxyCatalog.Items[i]
					c.Downloading = false
					if ctx.Err() != nil {
						c.StatusText = "已取消下载"
						c.ErrorText = ""
					} else {
						c.ErrorText = err.Error()
						c.StatusText = ""
					}
				}
			})
			return
		}

		a.postUI(func() {
			if i := a.proxyCatalogIndex(clientID); i >= 0 {
				c := &a.proxyCatalog.Items[i]
				c.Downloading = false
				c.Installing = true
				c.DownloadedPath = downloadedPath
				c.StatusText = "正在安装 / 解压…"
			}
		})

		installedExe, msg, installErr := installDownloadedProxyPackage(dataRoot, spec, downloadedPath, latestVer, isZip)
		a.postUI(func() {
			if i := a.proxyCatalogIndex(clientID); i >= 0 {
				c := &a.proxyCatalog.Items[i]
				c.Installing = false
				if installErr != nil {
					c.ErrorText = installErr.Error()
					c.StatusText = ""
					a.status = fmt.Sprintf("安装 %s 失败：%v", spec.Name, installErr)
					return
				}
				c.ErrorText = ""
				c.StatusText = msg
				if installedExe != "" {
					c.Installed = true
					c.ExecutablePath = installedExe
					c.InstalledVersion = latestVer
					c.UpdateAvailable = false
				}
			}
			a.status = msg
			a.scanOpenSourceProxies(true)
		})
	}()
}

func (a *App) selectProxyClientForLinkage(clientID string) {
	idx := a.proxyCatalogIndex(clientID)
	if idx < 0 {
		return
	}
	item := a.proxyCatalog.Items[idx]
	if !item.Spec.SupportsController {
		a.status = item.Spec.Name + " 为独立代理客户端，可与 Net Router 纯系统路由共存，无需开启 Mihomo 内核联动"
		return
	}
	exePath := item.ExecutablePath
	a.flClashExePath = exePath
	a.proxyCoreDisabled = false

	if a.engine.Store.Root != "" {
		saved, err := a.appSettingsStore.Update(func(s *AppSettings) error {
			s.ProxyClientID = item.Spec.ID
			s.ProxyExecutablePath = exePath
			s.FlClashExePath = exePath
			if len(item.Spec.WindowsExeNames) > 0 {
				s.ProxyExecutableName = ""
			}
			s.ProxyCoreDisabled = false
			return nil
		})
		if err != nil {
			logging.AppendRuntimeLog(a.engine.Store.Root, "切换联动开源代理失败："+err.Error())
			a.status = "保存代理选择失败：" + err.Error()
			return
		}
		a.appSettings.ProxyClientID = saved.ProxyClientID
		a.appSettings.ProxyExecutablePath = saved.ProxyExecutablePath
		a.appSettings.FlClashExePath = saved.FlClashExePath
		a.appSettings.ProxyExecutableName = saved.ProxyExecutableName
		a.appSettings.ProxyCoreDisabled = saved.ProxyCoreDisabled
		if a.settingsBaselineSet {
			a.settingsBaseline.ProxyClientID = saved.ProxyClientID
			a.settingsBaseline.ProxyExecutablePath = saved.ProxyExecutablePath
			a.settingsBaseline.FlClashExePath = saved.FlClashExePath
			a.settingsBaseline.ProxyExecutableName = saved.ProxyExecutableName
			a.settingsBaseline.ProxyCoreDisabled = saved.ProxyCoreDisabled
		}
	}
	dataRoot := a.engine.Store.Root
	curSettings := a.appSettings
	go func() {
		probe := ProbeProxyEnvironment(dataRoot, curSettings)
		a.postUI(func() { a.envProbe = probe })
	}()
	a.status = fmt.Sprintf("已选用 %s 作为联动代理内核", item.Spec.Name)
}

func (a *App) launchProxyClientByID(clientID string) {
	idx := a.proxyCatalogIndex(clientID)
	if idx < 0 {
		return
	}
	item := a.proxyCatalog.Items[idx]
	if item.ExecutablePath == "" {
		a.status = "未找到 " + item.Spec.Name + " 的安装路径，请先下载或重新扫描"
		return
	}
	if err := launchProxyClientApp(item.ExecutablePath); err != nil {
		a.status = fmt.Sprintf("启动 %s 失败：%v", item.Spec.Name, err)
		return
	}
	a.status = "已启动 " + item.Spec.Name
	go func() {
		time.Sleep(1500 * time.Millisecond)
		a.postUI(func() { a.scanOpenSourceProxies(true) })
	}()
}

func (a *App) saveGitHubMirrorPrefix() {
	normalized, err := normalizeGitHubMirrorPrefix(a.proxyCatalog.MirrorInput)
	if err != nil {
		a.proxyCatalog.MirrorErr = err.Error()
		return
	}
	a.proxyCatalog.MirrorErr = ""
	a.proxyCatalog.MirrorInput = normalized
	if a.engine.Store.Root != "" {
		saved, saveErr := a.appSettingsStore.Update(func(s *AppSettings) error {
			s.GitHubMirrorPrefix = normalized
			return nil
		})
		if saveErr != nil {
			a.proxyCatalog.MirrorErr = saveErr.Error()
			return
		}
		a.appSettings.GitHubMirrorPrefix = saved.GitHubMirrorPrefix
		if a.settingsBaselineSet {
			a.settingsBaseline.GitHubMirrorPrefix = saved.GitHubMirrorPrefix
		}
	}
	if normalized == "" {
		a.status = "已恢复直连 GitHub 官方下载"
	} else {
		a.status = "已保存自定义 GitHub 加速前缀"
	}
}

func (a *App) settingsOpenSourceProxyCard(c *ui.Context) {
	if !a.proxyCatalog.Initialized && !a.proxyCatalog.Scanning && a.engine.Store.Root != "" {
		a.scanOpenSourceProxies(false)
	}

	secondaryCard(c, iconDownload, "开源代理软件管理", "仅收录开源项目 · 支持自动识别本机安装与版本、一键下载安装包及更新检测", func() {
		ui.Button(c, "重新扫描").Height(28).Padding(0, 10).Radius(8).Shrink(0).
			Disabled(a.proxyCatalog.Scanning).
			OnClick(func() { a.scanOpenSourceProxies(true) })
		ui.Button(c, "检查全部更新").Height(28).Padding(0, 10).Radius(8).Shrink(0).
			Disabled(a.proxyCatalog.CheckingAll).
			OnClick(a.checkAllProxyClientUpdates)
	}, func() {
		activeID := a.appSettings.ProxyClientID
		if activeID == "" {
			if spec, ok := proxyClientByExecutable(a.envProbe.ExecutablePath); ok {
				activeID = spec.ID
			}
		}

		ui.Column(c).FillWidth().Gap(8).Children(func() {
			for i := range a.proxyCatalog.Items {
				item := a.proxyCatalog.Items[i]
				a.renderOpenSourceProxyRow(c, item, activeID)
			}
		})

		ui.Collapsible(c, "下载网络设置（可选自定义 GitHub 加速前缀）", &a.proxyCatalog.ShowMirrorOpts, func() {
			ui.Column(c).FillWidth().Gap(6).Padding(6, 0, 0, 0).Children(func() {
				ui.Row(c).FillWidth().Wrap().Gap(8).AlignItems(ui.Center).Children(func() {
					ui.TextInput(c, &a.proxyCatalog.MirrorInput).
						Label("GitHub 加速前缀").
						Placeholder("留空直连 GitHub 官方，如 https://你的镜像域名/").
						Grow(1).MinWidth(220)
					ui.Button(c, "保存前缀").Height(32).Padding(0, 12).Radius(8).Shrink(0).
						OnClick(a.saveGitHubMirrorPrefix)
				})
				if a.proxyCatalog.MirrorErr != "" {
					ui.Text(c, a.proxyCatalog.MirrorErr).FontSize(fontCaption).TextColor(danger)
				} else {
					ui.Text(c, "默认留空直连 GitHub Releases 官方地址，不内置任何第三方镜像。").FontSize(fontCaption).TextColor(muted)
				}
			})
		})
	})
}

func (a *App) renderOpenSourceProxyRow(c *ui.Context, item ProxyClientStatus, activeID string) {
	spec := item.Spec
	isActiveLink := !a.proxyCoreDisabled && spec.SupportsController && activeID == spec.ID

	borderCol := line
	bgCol := raised.Alpha(0.55)
	if isActiveLink {
		borderCol = teal.Alpha(0.45)
		bgCol = teal.Alpha(0.08)
	}

	ui.Column(c).FillWidth().Shrink(0).Padding(10, 12).Gap(6).Radius(10).
		Background(bgCol).Border(1, borderCol).Children(func() {
		// Row 1: Name + badges + actions
		ui.Row(c).FillWidth().Wrap().Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Text(c, spec.Name).FontSize(fontBody).Bold().TextColor(ink).SingleLine().Shrink(0)
			// License pill
			ui.Row(c).Shrink(0).Padding(2, 7).Radius(6).Background(glassPillBg).Border(1, line).Children(func() {
				ui.Text(c, spec.License).FontSize(fontCaption).TextColor(muted).SingleLine()
			})
			// Capability pill
			capText, capCol := "独立共存", muted
			if spec.SupportsController {
				capText, capCol = "支持分流联动", blue
			}
			ui.Row(c).Shrink(0).Padding(2, 7).Radius(6).Background(capCol.Alpha(0.10)).Border(1, capCol.Alpha(0.28)).Children(func() {
				ui.Text(c, capText).FontSize(fontCaption).TextColor(capCol).SingleLine()
			})

			// Install / Running status pill
			stText, stCol := "未安装", muted
			switch {
			case item.Running:
				stText, stCol = "运行中", teal
			case item.Installed:
				stText, stCol = "已安装", blue
			}
			envBadge(c, stText, stCol)

			if item.InstalledVersion != "" {
				ui.Text(c, "v"+item.InstalledVersion).FontSize(fontCaption).TextColor(muted).SingleLine().Shrink(0)
			}
			if item.UpdateAvailable && item.LatestVersion != "" {
				envBadge(c, "新版本 v"+item.LatestVersion, warning)
			} else if item.Checked && item.LatestVersion != "" && !item.Installed {
				ui.Text(c, "最新 v"+item.LatestVersion).FontSize(fontCaption).TextColor(muted).SingleLine().Shrink(0)
			}
			if isActiveLink {
				envBadge(c, "当前联动", teal)
			}

			ui.Box(c).Grow(1)

			// Action buttons
			switch {
			case item.Downloading:
				ui.Button(c, "取消").Height(26).Padding(0, 10).Radius(7).Shrink(0).
					OnClick(func() { a.cancelProxyClientDownload(spec.ID) })
			case item.Installing:
				ui.Text(c, "安装中…").FontSize(fontCaption).TextColor(teal).SingleLine().Shrink(0)
			case !item.Installed:
				primaryButton(c, "一键下载").Height(26).Padding(0, 10).Radius(7).Shrink(0).
					Tooltip("从 GitHub 官方 Releases 下载适配当前系统的安装包").
					OnClick(func() { a.downloadAndInstallProxyClient(spec.ID) })
			case item.UpdateAvailable:
				primaryButton(c, "更新 v"+item.LatestVersion).Height(26).Padding(0, 10).Radius(7).Shrink(0).
					OnClick(func() { a.downloadAndInstallProxyClient(spec.ID) })
			}

			if item.Installed && !item.Running && !item.Downloading && !item.Installing {
				ui.Button(c, "启动").Height(26).Padding(0, 10).Radius(7).Shrink(0).
					OnClick(func() { a.launchProxyClientByID(spec.ID) })
			}
			if item.Installed && spec.SupportsController && !isActiveLink && !item.Downloading {
				ui.Button(c, "选用联动").Height(26).Padding(0, 10).Radius(7).Shrink(0).
					Tooltip("切换 Net Router 代理内核联动到此开源客户端").
					OnClick(func() { a.selectProxyClientForLinkage(spec.ID) })
			}
			if !item.Downloading && !item.Installing {
				chkLabel := "检查更新"
				if !item.Installed {
					chkLabel = "查版本"
				}
				ui.Button(c, chkLabel).Height(26).Padding(0, 10).Radius(7).Shrink(0).
					Disabled(item.Checking).
					OnClick(func() { a.checkProxyClientUpdate(spec.ID) })
			}
			ui.Button(c, "GitHub").Height(26).Padding(0, 10).Radius(7).Shrink(0).
				Tooltip(spec.RepoURL()).
				OnClick(func() { _ = openExternalURL(spec.RepoURL()) })
		})

		// Row 2: summary / executable path / live status or error
		detail := spec.Summary
		detailCol := muted
		switch {
		case item.ErrorText != "":
			detail = item.ErrorText
			detailCol = danger
		case item.StatusText != "":
			detail = item.StatusText
			if item.Downloading || item.Installing {
				detailCol = teal
			}
		case item.ExecutablePath != "":
			detail = item.ExecutablePath
		}
		ui.Text(c, detail).FontSize(fontCaption).TextColor(detailCol).SingleLine().Tooltip(detail)
	})
}
