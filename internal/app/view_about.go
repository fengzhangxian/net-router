package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/egoist/mygo/ui"
)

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
		a.updateState.ErrorText = "该发行版未提供可自动下载的 Windows amd64 文件，请前往 GitHub Releases 手动下载"
		a.status = a.updateState.ErrorText
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.updateCancel = cancel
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
			a.updateCancel = nil
			if err != nil {
				a.updateState.ErrorText = err.Error()
				a.updateState.StatusText = "下载未完成"
				a.status = "更新失败：" + err.Error()
				return
			}
			a.updateState.DownloadedPath = downloadedPath
			a.updateState.Applying = true
			a.updateState.StatusText = "SHA-256 校验通过，正在启动更新…"
			a.status = "校验通过，正在启动更新…"
			if launchErr := launchDownloadedUpdate(downloadedPath, isInstaller, updatesDir); launchErr != nil {
				a.updateState.Applying = false
				a.updateState.ErrorText = launchErr.Error()
				a.updateState.StatusText = "启动更新程序失败"
				a.status = "启动更新失败：" + launchErr.Error()
				return
			}
			a.quit()
		})
	}()
}

func (a *App) cancelUpdateDownload() {
	if a.updateCancel != nil {
		a.updateCancel()
		a.updateCancel = nil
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
	card(c, "Net Router", "", func() {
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
				ui.Text(c, GitHubRepoURL).FontSize(fontSmall).TextColor(muted).SingleLine().Selectable().Tooltip(GitHubRepoURL)
			})
			ui.Row(c).Shrink(0).Wrap().Gap(8).AlignItems(ui.Center).Children(func() {
				ui.Button(c, "GitHub 仓库").Radius(9).OnClick(func() { a.openExternalLink(GitHubRepoURL) })
				ui.Button(c, "发行版本").Radius(9).OnClick(func() { a.openExternalLink(GitHubReleasesURL) })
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
			dotColor = teal
			headline = "当前已是最新版本 v" + Version
		}

		ui.Row(c).FillWidth().Wrap().Gap(10).AlignItems(ui.Center).Children(func() {
			ui.Row(c).Grow(1).MinWidth(180).Gap(8).AlignItems(ui.Center).Children(func() {
				statusLed(c, dotColor, 7)
				ui.Text(c, headline).FontSize(fontBody).Bold().SingleLine()
			})
			ui.Row(c).Shrink(0).Wrap().Gap(8).AlignItems(ui.Center).Children(func() {
				if st.Downloading {
					ui.Button(c, "取消下载").Radius(9).OnClick(a.cancelUpdateDownload)
				} else {
					var checkBtn ui.Element
					if st.Available {
						checkBtn = ui.Button(c, "检查更新").Radius(9)
					} else {
						checkBtn = primaryButton(c, "检查更新")
					}
					checkBtn.Disabled(st.Checking || st.Applying).OnClick(func() { a.checkForUpdates(false) })
					if st.Available {
						updateLabel := "一键更新"
						if st.AssetSize > 0 {
							updateLabel = fmt.Sprintf("一键更新 (%s)", formatByteSize(st.AssetSize))
						}
						primaryButton(c, updateLabel).Disabled(st.Checking || st.Applying).OnClick(a.startOneClickUpdate)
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
				if st.IsInstaller {
					modeLabel = "安装程序覆盖"
				}
				metaParts = append(metaParts, "更新方式："+modeLabel)
			}
			if st.ChecksumsURL != "" {
				metaParts = append(metaParts, "SHA-256 校验：已启用")
			}
			ui.Row(c).FillWidth().Wrap().Gap(12).AlignItems(ui.Center).Children(func() {
				ui.Text(c, strings.Join(metaParts, "  ·  ")).FontSize(fontCaption).TextColor(muted).Grow(1).MinWidth(0)
				if st.ReleaseURL != "" {
					ui.Button(c, "查看详情").Radius(9).OnClick(func() { a.openExternalLink(st.ReleaseURL) })
				}
			})
		}

		if st.Available && strings.TrimSpace(st.ReleaseNotes) != "" {
			lines := strings.Split(strings.ReplaceAll(st.ReleaseNotes, "\r\n", "\n"), "\n")
			if len(lines) > 12 {
				lines = append(lines[:12], "…（完整说明请点击「查看详情」）")
			}
			ui.Column(c).FillWidth().Gap(4).Padding(10, 12).Radius(8).Background(raised).Border(1, line).Children(func() {
				ui.Text(c, "版本 "+st.TagName+" 更新说明").FontSize(fontSmall).Bold()
				for i, ln := range lines {
					ln = strings.TrimSpace(ln)
					if ln == "" {
						continue
					}
					c.Key(fmt.Sprintf("rel-note-%d", i))
					ui.Text(c, ln).FontSize(fontSmall).TextColor(muted)
				}
			})
		}
	})
}

func (a *App) aboutRuntimeCard(c *ui.Context) {
	exePath, _ := os.Executable()
	installMode := "便携版"
	if isInstalledApp(exePath) {
		installMode = "安装版"
	}
	cardIcon(c, iconInfo, "运行信息", "", func() {
		kvRow := func(label, value string) {
			ui.Row(c).FillWidth().Wrap().Gap(8).AlignItems(ui.Center).Children(func() {
				ui.Text(c, label).FontSize(fontSmall).TextColor(muted).Width(84).Shrink(0)
				ui.Text(c, value).FontSize(fontSmall).Grow(1).MinWidth(0).SingleLine().Selectable().Tooltip(value)
			})
		}
		kvRow("运行形态", installMode+" · Windows amd64")
		kvRow("开源协议", OpenSourceLicense)
		kvRow("数据目录", a.engine.Store.Root)
		if exePath != "" {
			kvRow("程序路径", exePath)
		}
	})
}
