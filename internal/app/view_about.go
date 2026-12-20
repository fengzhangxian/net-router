package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/egoist/mygo/ui"
	"github.com/egoist/mygo/ui/markdown"
)

var (
	cachedMDThemeSkinID string
	cachedMDThemeFontID string
	cachedMDThemeHighC  bool
	cachedMDTheme       *markdown.Theme
)

func releaseNotesMarkdownTheme() *markdown.Theme {
	hc := highContrastRendering.Load()
	if cachedMDTheme != nil && cachedMDThemeSkinID == activeSkinID && cachedMDThemeFontID == activeFontID && cachedMDThemeHighC == hc {
		return cachedMDTheme
	}
	th := &markdown.Theme{
		FontSize:            fontSmall,
		Font:                activeFontStack(),
		CodeFont:            activeMonoFontStack(),
		LineHeight:          1.55,
		CodeLineHeight:      1.45,
		Text:                ink.Alpha(0.92),
		Muted:               muted,
		Link:                cyan,
		Strong:              ink,
		StrongWeight:        650,
		Code:                teal,
		CodeBackground:      teal.Alpha(0.12),
		CodeSize:            0.90,
		BlockSpacing:        0.55,
		ItemSpacing:         0.25,
		ListIndent:          1.45,
		QuoteBar:            teal.Alpha(0.55),
		QuoteText:           muted,
		Rule:                line,
		CodeBlockBackground: deep.Alpha(0.72),
		CodeBlockBorder:     line,
		CodeBlockRadius:     8,
		CodeBlockPadding:    0.75,
		TableBorder:         line,
		TableHeader:         panel,
		Headings: [6]markdown.HeadingStyle{
			{Size: 1.32, Weight: 700, Color: ink, Top: 0.75, Bottom: 0.35},
			{Size: 1.20, Weight: 700, Color: ink, Top: 0.65, Bottom: 0.30},
			{Size: 1.08, Weight: 650, Color: teal, Top: 0.55, Bottom: 0.25},
			{Size: 1.00, Weight: 600, Color: ink, Top: 0.45, Bottom: 0.20},
			{Size: 0.96, Weight: 600, Color: muted, Top: 0.40, Bottom: 0.20},
			{Size: 0.92, Weight: 600, Color: muted, Top: 0.35, Bottom: 0.15},
		},
	}
	cachedMDTheme = th
	cachedMDThemeSkinID = activeSkinID
	cachedMDThemeFontID = activeFontID
	cachedMDThemeHighC = hc
	return cachedMDTheme
}

func (a *App) checkForUpdates(silent bool) {
	if a.updateState.Checking || a.updateState.Downloading || a.updateState.Applying {
		return
	}
	a.updateState.Checking = true
	a.updateState.ErrorText = ""
	if !silent {
		a.updateState.StatusText = "正在从 GitHub 检查最新版本…"
		a.status = "正在检查更新…"
	}
	apiURL := strings.TrimSpace(a.updateAPIURL)
	if apiURL == "" {
		apiURL = GitHubLatestAPIURL
	}
	exePath, _ := os.Executable()
	preferInstaller := isInstalledApp(exePath)

	go func() {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		res, err := checkGitHubUpdate(ctx, nil, apiURL, Version, preferInstaller)
		a.postUI(func() {
			a.updateState.Checking = false
			if err != nil {
				if !silent {
					a.updateState.ErrorText = err.Error()
					a.updateState.StatusText = "检查更新失败"
					a.status = "检查更新失败：" + err.Error()
				}
				return
			}
			a.updateState.Checked = true
			a.updateState.CheckedAt = res.CheckedAt
			a.updateState.Available = res.Available
			a.updateState.LatestVersion = res.LatestVersion
			a.updateState.TagName = res.TagName
			a.updateState.ReleaseNotes = res.ReleaseNotes
			a.updateState.ReleaseURL = res.ReleaseURL
			a.updateState.PublishedAt = res.PublishedAt
			a.updateState.AssetName = res.AssetName
			a.updateState.AssetURL = res.AssetURL
			a.updateState.AssetSize = res.AssetSize
			a.updateState.ChecksumsURL = res.ChecksumsURL
			a.updateState.IsInstaller = res.IsInstaller
			a.updateState.ErrorText = ""
			if res.Available {
				a.updateState.StatusText = "发现新版本 v" + res.LatestVersion
				if !silent {
					a.status = "发现新版本 v" + res.LatestVersion
				}
			} else {
				a.updateState.StatusText = "当前已是最新版本"
				if !silent {
					a.status = "当前已是最新版本 v" + Version
				}
			}
		})
	}()
}

func (a *App) startOneClickUpdate() {
	if a.updateState.Downloading || a.updateState.Applying || !a.updateState.Available {
		return
	}
	if strings.TrimSpace(a.updateState.AssetURL) == "" {
		a.updateState.ErrorText = fmt.Sprintf("该发行版未提供可自动下载的 %s %s 文件，请前往 GitHub Releases 手动下载", platformOSDisplayName(), runtime.GOARCH)
		a.status = a.updateState.ErrorText
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.updateCancelMu.Lock()
	a.updateCancel = cancel
	a.updateCancelMu.Unlock()
	a.updateState.Downloading = true
	a.updateState.ErrorText = ""
	a.updateState.Downloaded = 0
	a.updateState.Total = a.updateState.AssetSize
	a.updateState.StatusText = "正在下载 " + a.updateState.AssetName + "…"
	a.status = "正在下载更新 " + a.updateState.TagName + "…"

	assetName := a.updateState.AssetName
	assetURL := a.updateState.AssetURL
	checksumsURL := a.updateState.ChecksumsURL
	isInstaller := a.updateState.IsInstaller
	updatesDir := filepath.Join(a.engine.Store.Root, "updates")
	allowLocal := strings.TrimSpace(a.updateAPIURL) != ""

	go func() {
		defer cancel()
		downloadedPath, err := downloadUpdateAsset(ctx, nil, updatesDir, assetName, assetURL, checksumsURL, allowLocal, func(downloaded, total int64) {
			a.postUI(func() {
				a.updateState.Downloaded = downloaded
				if total > 0 {
					a.updateState.Total = total
				}
			})
		})
		a.postUI(func() {
			a.updateState.Downloading = false
			a.updateCancelMu.Lock()
			a.updateCancel = nil
			a.updateCancelMu.Unlock()
			if err != nil {
				a.updateState.ErrorText = err.Error()
				a.updateState.StatusText = "下载未完成"
				a.status = "更新失败：" + err.Error()
				return
			}
			a.updateState.DownloadedPath = downloadedPath
			if a.busy {
				a.updateState.Applying = false
				a.updateState.StatusText = "SHA-256 校验通过，等待当前任务完成后即可安装"
				a.status = "更新包已校验完成，请待当前网络操作结束后重新点击更新"
				return
			}
			a.updateState.Applying = true
			a.updateState.StatusText = "SHA-256 校验通过，正在启动更新…"
			a.status = "校验通过，正在启动更新…"
			go func() {
				launchErr := launchDownloadedUpdate(downloadedPath, isInstaller, updatesDir)
				a.postUI(func() {
					if launchErr != nil {
						a.updateState.Applying = false
						a.updateState.ErrorText = launchErr.Error()
						a.updateState.StatusText = "启动更新程序失败"
						a.status = "启动更新失败：" + launchErr.Error()
						return
					}
					a.quit()
				})
			}()
		})
	}()
}

func (a *App) cancelUpdateDownload() {
	a.updateCancelMu.Lock()
	cancel := a.updateCancel
	a.updateCancel = nil
	a.updateCancelMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (a *App) openExternalLink(target string) {
	if err := openExternalURL(target); err != nil {
		a.status = "打开链接失败：" + err.Error()
	}
}

func (a *App) aboutPage(c *ui.Context) {
	ui.Column(c).FillWidth().Gap(14).Children(func() {
		a.aboutIdentityCard(c)
		a.aboutUpdateCard(c)
		a.aboutRuntimeCard(c)
	})
}

func (a *App) aboutIdentityCard(c *ui.Context) {
	cardPanel(c, 18, 10).Children(func() {
		ui.Row(c).FillWidth().Wrap().Gap(14).AlignItems(ui.Center).Children(func() {
			ui.Box(c).Size(48, 48).Radius(14).Center().Shrink(0).
				LinearGradient(ui.LinearGradient{Angle: 135, From: teal, To: blue}).
				Shadow(0, 4, 18, 0, teal.Alpha(0.32)).Children(func() {
				ui.Image(c, logo).Width(30).Height(30)
			})
			ui.Column(c).Grow(1).MinWidth(180).Gap(4).Children(func() {
				ui.Row(c).Wrap().Gap(8).AlignItems(ui.Center).Children(func() {
					ui.Text(c, "Net Router").FontSize(fontHeading).Bold().SingleLine()
					ui.Row(c).Shrink(0).Padding(2, 8).Radius(6).Background(teal.Alpha(0.14)).Border(1, teal.Alpha(0.32)).Children(func() {
						ui.Text(c, "v"+Version).FontSize(fontCaption).Bold().TextColor(teal).SingleLine()
					})
					ui.Row(c).Shrink(0).Padding(2, 8).Radius(6).Background(raised).Border(1, line).Children(func() {
						ui.Text(c, OpenSourceLicense).FontSize(fontCaption).TextColor(muted).SingleLine()
					})
				})
				ui.Text(c, "通用多网卡网络路由与智能分流桌面工具 · "+GitHubRepoURL).FontSize(fontSmall).TextColor(muted).SingleLine().Selectable().Tooltip(GitHubRepoURL)
			})
			ui.Row(c).Shrink(0).Wrap().Gap(8).AlignItems(ui.Center).Children(func() {
				ui.Button(c, "GitHub 仓库").Height(32).Radius(9).OnClick(func() { a.openExternalLink(GitHubRepoURL) })
				ui.Button(c, "发行版本").Height(32).Radius(9).OnClick(func() { a.openExternalLink(GitHubReleasesURL) })
			})
		})
	})
}

func (a *App) aboutUpdateCard(c *ui.Context) {
	cardIcon(c, iconDownload, "软件更新", "", func() {
		st := a.updateState
		dotColor := muted
		headline := "当前版本 v" + Version
		switch {
		case st.Checking:
			dotColor = blue
			headline = "正在检查 GitHub 最新版本…"
		case st.Downloading:
			dotColor = teal
			headline = "正在下载 v" + st.LatestVersion
		case st.Applying:
			dotColor = teal
			headline = "校验通过，正在启动更新…"
		case st.ErrorText != "":
			dotColor = danger
			headline = "检查或下载更新失败"
		case st.Available:
			dotColor = warning
			headline = fmt.Sprintf("发现新版本 v%s（当前 v%s）", st.LatestVersion, Version)
		case st.Checked:
			dotColor = topoColProxy
			headline = "当前已是最新版本 v" + Version
		}

		ui.Row(c).FillWidth().Wrap().Gap(10).AlignItems(ui.Center).Children(func() {
			ui.Row(c).Grow(1).MinWidth(180).Gap(8).AlignItems(ui.Center).Children(func() {
				statusLed(c, dotColor, 7)
				ui.Text(c, headline).FontSize(fontBody).Bold().SingleLine()
			})
			ui.Row(c).Shrink(0).Wrap().Gap(8).AlignItems(ui.Center).Children(func() {
				if st.Downloading {
					ui.Button(c, "取消下载").Height(32).Radius(9).OnClick(a.cancelUpdateDownload)
				} else {
					if st.Checked && st.ReleaseURL != "" {
						ui.Button(c, "查看详情").Height(32).Radius(9).OnClick(func() { a.openExternalLink(st.ReleaseURL) })
					}
					if st.Available {
						ui.Button(c, "检查更新").Height(32).Radius(9).Disabled(st.Checking || st.Applying).OnClick(func() { a.checkForUpdates(false) })
						updateLabel := "一键更新"
						if st.AssetSize > 0 {
							updateLabel = fmt.Sprintf("一键更新 (%s)", formatByteSize(st.AssetSize))
						}
						primaryButtonState(c, updateLabel, st.Checking || st.Applying).Height(32).OnClick(a.startOneClickUpdate)
					} else {
						primaryButtonState(c, "检查更新", st.Checking || st.Applying).Height(32).OnClick(func() { a.checkForUpdates(false) })
					}
				}
			})
		})

		if st.Downloading {
			pct := float32(0)
			progressText := formatByteSize(st.Downloaded)
			if st.Total > 0 {
				pct = float32(st.Downloaded) / float32(st.Total)
				if pct > 1 {
					pct = 1
				}
				progressText = fmt.Sprintf("%s / %s (%.0f%%)", formatByteSize(st.Downloaded), formatByteSize(st.Total), pct*100)
			}
			ui.Column(c).FillWidth().Gap(6).Children(func() {
				ui.Row(c).FillWidth().AlignItems(ui.Center).Children(func() {
					ui.Text(c, st.AssetName).FontSize(fontSmall).TextColor(muted).Grow(1).MinWidth(0).SingleLine()
					ui.Text(c, progressText).FontSize(fontSmall).TextColor(teal).SingleLine().Shrink(0)
				})
				ui.Box(c).FillWidth().Height(8).Radius(4).Background(raised).Border(1, line).Draw(func(p *ui.Painter, r ui.Rect) {
					if pct <= 0 {
						return
					}
					fillW := r.W * pct
					if fillW < 6 {
						fillW = 6
					}
					if fillW > r.W {
						fillW = r.W
					}
					p.Fill(ui.Rect{X: r.X, Y: r.Y, W: fillW, H: r.H}, teal, 4)
				})
			})
		}

		if st.ErrorText != "" {
			ui.Row(c).FillWidth().Padding(8, 12).Radius(8).Background(danger.Alpha(0.10)).Border(1, danger.Alpha(0.30)).Children(func() {
				ui.Text(c, st.ErrorText).FontSize(fontSmall).TextColor(danger).Grow(1).MinWidth(0)
			})
		}

		if st.Checked {
			metaParts := []string{"更新源：GitHub Releases"}
			if st.PublishedAt != "" {
				metaParts = append(metaParts, "发布时间："+st.PublishedAt)
			}
			if st.AssetName != "" {
				modeLabel := "便携版替换"
				if runtime.GOOS == "darwin" {
					if st.IsInstaller || strings.HasSuffix(strings.ToLower(st.AssetName), ".dmg") {
						modeLabel = "磁盘镜像安装"
					} else {
						modeLabel = "应用包静默覆盖"
					}
				} else if st.IsInstaller {
					modeLabel = "安装程序覆盖"
				}
				metaParts = append(metaParts, "更新方式："+modeLabel)
			}
			if st.ChecksumsURL != "" {
				metaParts = append(metaParts, "SHA-256 校验：已启用")
			}
			ui.Row(c).FillWidth().Wrap().Gap(12).AlignItems(ui.Center).Children(func() {
				ui.Text(c, strings.Join(metaParts, " · ")).FontSize(fontCaption).TextColor(muted).Grow(1).MinWidth(0)
			})
		}

		if st.Available && strings.TrimSpace(st.ReleaseNotes) != "" {
			if st.ReleaseNotes != a.aboutReleaseNotesRaw {
				a.aboutReleaseNotesRaw = st.ReleaseNotes
				a.aboutReleaseNotesNorm = strings.ReplaceAll(strings.TrimSpace(st.ReleaseNotes), "\r\n", "\n")
			}
			a.aboutMarkdownOpts.Theme = releaseNotesMarkdownTheme()
			if a.aboutMarkdownOpts.OnLink == nil {
				a.aboutMarkdownOpts.OnLink = a.openExternalLink
			}
			a.aboutMarkdownOpts.WrapCode = true
			ui.Column(c).FillWidth().Gap(8).Padding(12, 14).Radius(10).Background(raised).Border(1, line).Children(func() {
				ui.Text(c, "版本 "+st.TagName+" 更新说明").FontSize(fontSmall).Bold().SingleLine()
				ui.Scroll(c).TrackScroll(&a.aboutReleaseNotesScroll).FillWidth().MaxHeight(300).Label("版本更新说明").Children(func() {
					markdown.View(c, a.aboutReleaseNotesNorm, &a.aboutMarkdownOpts)
				})
			})
		}
	})
}

var (
	runtimeExeOnce   sync.Once
	runtimeExePath   string
	runtimeInstalled bool
)

func cachedRuntimeExecutableInfo() (string, bool) {
	runtimeExeOnce.Do(func() {
		runtimeExePath, _ = os.Executable()
		runtimeInstalled = isInstalledApp(runtimeExePath)
	})
	return runtimeExePath, runtimeInstalled
}

func (a *App) aboutRuntimeCard(c *ui.Context) {
	exePath, installed := cachedRuntimeExecutableInfo()
	installMode := "便携版"
	if runtime.GOOS == "darwin" {
		if installed {
			installMode = "应用包"
		} else {
			installMode = "独立执行文件"
		}
	} else if installed {
		installMode = "安装版"
	}
	cardIcon(c, iconInfo, "运行信息", "", func() {
		kvRow := func(label, value, openDir string) {
			ui.Row(c).FillWidth().Wrap().Gap(8).AlignItems(ui.Center).Children(func() {
				ui.Text(c, label).FontSize(fontSmall).TextColor(muted).Width(84).Shrink(0)
				ui.Text(c, value).FontSize(fontSmall).Grow(1).MinWidth(0).SingleLine().Selectable().Tooltip(value)
				if openDir != "" {
					ui.Button(c, "打开目录").Height(26).Radius(7).Shrink(0).OnClick(func() {
						if err := openLocalDir(openDir); err != nil {
							a.status = "打开目录失败：" + err.Error()
						}
					})
				}
			})
		}
		kvRow("运行形态", fmt.Sprintf("%s · %s %s", installMode, platformOSDisplayName(), platformArchDisplayName()), "")
		kvRow("数据目录", a.engine.Store.Root, a.engine.Store.Root)
		if exePath != "" {
			kvRow("程序路径", exePath, filepath.Dir(exePath))
		}
	})
}
