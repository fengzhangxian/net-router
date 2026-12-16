package app

import (
	"fmt"
	"strings"

	"github.com/egoist/mygo/ui"
	"net-router/internal/network"
)

const (
	onboardingStepNICs    = 0
	onboardingStepMode    = 1
	onboardingStepStartup = 2
	onboardingStepCount   = 3
)

// OnboardingState tracks the interactive 3-step first-run setup wizard.
// Keeping it self-contained avoids any extra work on normal UI frames when
// the wizard is closed.
type OnboardingState struct {
	Open         bool
	Dismissed    bool
	AutoChecked  bool
	Step         int
	Order        []EgressPreference
	UseProxy     bool
	StartOnLogin bool
	AutoApply    bool
	SilentStart  bool
	Error        string
}

type onboardingNICDrag struct {
	ID string
}

// baselineSchemeFromSnapshot constructs a ready-to-save DesktopScheme from the
// current user priority draft (or live recommended physical NIC order). It
// works for all 4 physical layouts (Ethernet-only, Wi-Fi-only, Ethernet+Wi-Fi,
// and multi-wired/multi-wireless) without requiring proxy or subscription setup.
func (a *App) baselineSchemeFromSnapshot(snapshot network.Snapshot) DesktopScheme {
	var order []EgressPreference
	if a.egressEdit != nil && len(a.egressEdit.Working) > 0 {
		order = EffectiveEgressOrder(snapshot, a.egressEdit.Working)
	}
	if len(order) == 0 {
		order = RecommendedPhysicalOrder(snapshot)
	}
	return a.buildSchemeFromOrder(snapshot, order, a.startupEnabled)
}

type schemeFormSnapshot struct {
	subscriptions     []SubscriptionSource
	companyDNS        string
	companyDNSManual  bool
	exclusions        string
	proxyCoreDisabled bool
}

func (a *App) captureSchemeFormSnapshot() schemeFormSnapshot {
	return schemeFormSnapshot{
		subscriptions:     a.schemeSubscriptionsForSave(),
		companyDNS:        strings.TrimSpace(a.companyDNS),
		companyDNSManual:  a.companyDNSManual,
		exclusions:        a.exclusions,
		proxyCoreDisabled: a.proxyCoreDisabled,
	}
}

func (a *App) buildSchemeFromOrder(snapshot network.Snapshot, order []EgressPreference, startOnLogin bool) DesktopScheme {
	return buildSchemeFromOrderWithInputs(snapshot, order, startOnLogin, a.captureSchemeFormSnapshot())
}

func buildSchemeFromOrderWithInputs(snapshot network.Snapshot, order []EgressPreference, startOnLogin bool, form schemeFormSnapshot) DesktopScheme {
	normalized := normalizeEgressPreferences(order)
	if len(normalized) == 0 {
		normalized = RecommendedPhysicalOrder(snapshot)
	}
	if len(normalized) > 0 {
		normalized = EffectiveEgressOrder(snapshot, normalized)
	}
	scheme := DesktopScheme{
		ID:                "default",
		Name:              "智能分流",
		Mode:              "split",
		Enabled:           true,
		ProfileMode:       "local",
		Subscriptions:     append([]SubscriptionSource(nil), form.subscriptions...),
		CompanyDNS:        form.companyDNS,
		CompanyDNSManual:  form.companyDNSManual,
		ProfileExclusions: form.exclusions,
		FailoverToWired:   true,
		StartOnLogin:      startOnLogin,
		AutoAdaptNICs:     false,
		DefaultEgress:     normalized,
	}
	if form.proxyCoreDisabled {
		scheme.Name = "通用网络路由"
	}
	if primary := primarySubscriptionSource(scheme.Subscriptions); primary != nil && primary.URL != "" {
		scheme.ProfileMode = "subscription"
	}
	scheme = resolveSchemeAdapters(scheme, snapshot)
	if scheme.CompanyDNS == "" && scheme.WiredID != "" {
		if ad, err := snapshot.Adapter(scheme.WiredID); err == nil {
			scheme.CompanyDNS = firstIPv4DNS(ad)
		}
	}
	return scheme
}

// openOnboardingWizard initializes and opens the 3-step setup wizard.
// When manual is false (auto-open on first launch), it stays closed if the
// user already completed or dismissed onboarding.
func (a *App) openOnboardingWizard(manual bool) {
	if !manual && (a.onboarding.AutoChecked || a.onboarding.Dismissed || a.appSettings.SetupCompleted || a.scheme != nil) {
		return
	}
	a.onboarding.AutoChecked = true
	var initialOrder []EgressPreference
	if a.scheme != nil && len(a.scheme.DefaultEgress) > 0 {
		initialOrder = EffectiveEgressOrder(a.snapshot, a.scheme.DefaultEgress)
	} else if a.egressEdit != nil && len(a.egressEdit.Working) > 0 {
		initialOrder = EffectiveEgressOrder(a.snapshot, a.egressEdit.Working)
	} else {
		initialOrder = RecommendedPhysicalOrder(a.snapshot)
	}
	a.onboarding = OnboardingState{
		Open:         true,
		Dismissed:    false,
		AutoChecked:  true,
		Step:         onboardingStepNICs,
		Order:        append([]EgressPreference(nil), initialOrder...),
		UseProxy:     !a.proxyCoreDisabled,
		StartOnLogin: a.startupEnabled,
		AutoApply:    a.autoApplyOnStart,
		SilentStart:  a.silentStart,
	}
	if !manual {
		// Fresh install always recommends pure universal routing (proxy optional).
		a.onboarding.UseProxy = false
		a.onboarding.AutoApply = true
	}
}

func (a *App) refreshOnboardingOrder() {
	existing := normalizeEgressPreferences(a.onboarding.Order)
	if len(existing) == 0 {
		a.onboarding.Order = RecommendedPhysicalOrder(a.snapshot)
		return
	}
	a.onboarding.Order = EffectiveEgressOrder(a.snapshot, existing)
}

func (a *App) onboardingSetPrimary(id string) {
	idx := egressIndex(a.onboarding.Order, id)
	if idx <= 0 {
		return
	}
	item := a.onboarding.Order[idx]
	next := make([]EgressPreference, 0, len(a.onboarding.Order))
	next = append(next, item)
	next = append(next, a.onboarding.Order[:idx]...)
	next = append(next, a.onboarding.Order[idx+1:]...)
	a.onboarding.Order = next
}

func (a *App) onboardingMove(id string, delta int) {
	from := egressIndex(a.onboarding.Order, id)
	if from < 0 || delta == 0 {
		return
	}
	to := from + delta
	if to < 0 {
		to = 0
	}
	if to >= len(a.onboarding.Order) {
		to = len(a.onboarding.Order) - 1
	}
	if to == from {
		return
	}
	item := a.onboarding.Order[from]
	rest := append([]EgressPreference(nil), a.onboarding.Order[:from]...)
	rest = append(rest, a.onboarding.Order[from+1:]...)
	next := make([]EgressPreference, 0, len(a.onboarding.Order))
	next = append(next, rest[:to]...)
	next = append(next, item)
	next = append(next, rest[to:]...)
	a.onboarding.Order = next
}

func (a *App) onboardingMoveTo(id string, index int) {
	from := egressIndex(a.onboarding.Order, id)
	if from < 0 {
		return
	}
	rest := append([]EgressPreference(nil), a.onboarding.Order[:from]...)
	rest = append(rest, a.onboarding.Order[from+1:]...)
	if index < 0 {
		index = 0
	}
	if index > len(rest) {
		index = len(rest)
	}
	if index == from {
		return
	}
	item := a.onboarding.Order[from]
	next := make([]EgressPreference, 0, len(a.onboarding.Order))
	next = append(next, rest[:index]...)
	next = append(next, item)
	next = append(next, rest[index:]...)
	a.onboarding.Order = next
}

func (a *App) markSetupCompleted() {
	if a.appSettings.SetupCompleted {
		return
	}
	a.appSettings.SetupCompleted = true
	if a.settingsBaselineSet {
		a.settingsBaseline.SetupCompleted = true
	}
	persist := func() {
		_, _ = a.appSettingsStore.Update(func(s *AppSettings) error {
			s.SetupCompleted = true
			return nil
		})
	}
	if a.win == nil {
		persist()
	} else {
		go persist()
	}
}

func (a *App) skipOnboardingWizard() {
	a.onboarding.Open = false
	a.onboarding.Dismissed = true
	a.markSetupCompleted()
	a.status = "已跳过首次引导，随时可在「设置 → 常规」重新运行配置向导"
}

// completeOnboardingWizard atomically persists the user's chosen NIC priority,
// routing/proxy mode, startup flags, and network scheme, then applies the plan
// (or performs a single unified UAC elevation when not elevated).
func (a *App) completeOnboardingWizard() {
	if a.busy {
		return
	}
	a.onboarding.Error = ""
	order := normalizeEgressPreferences(a.onboarding.Order)
	if len(order) == 0 {
		order = RecommendedPhysicalOrder(a.snapshot)
	}
	useProxy := a.onboarding.UseProxy
	wantStartup := a.onboarding.StartOnLogin
	wantAutoApply := a.onboarding.AutoApply
	wantSilent := a.onboarding.SilentStart
	currentStartup := a.startupEnabled
	snapshot := a.snapshot
	dataRoot := a.engine.Store.Root

	// Build candidate scheme keeping StartOnLogin aligned with confirmed OS state
	// until startup.SetEnabled succeeds.
	prevProxyDisabled := a.proxyCoreDisabled
	a.proxyCoreDisabled = !useProxy
	scheme := a.buildSchemeFromOrder(snapshot, order, currentStartup)
	a.proxyCoreDisabled = prevProxyDisabled

	a.busy = true
	a.status = "正在保存并启用配置…"
	run := func() {
		savedSettings, err := a.appSettingsStore.Update(func(s *AppSettings) error {
			s.ProxyCoreDisabled = !useProxy
			s.GatewayEnabled = useProxy
			s.AutoUpdateSubscription = false
			s.ManagedDNS.Enabled = false
			if !useProxy {
				s.AutoStartFlClash = false
			}
			s.AutoFallback = true
			s.AutoApplyOnStart = wantAutoApply
			s.SilentStart = wantSilent
			s.SetupCompleted = true
			return nil
		})
		if err != nil {
			a.postUI(func() {
				a.busy = false
				a.onboarding.Error = "保存引导设置失败：" + err.Error()
				a.status = a.onboarding.Error
			})
			return
		}
		// Refresh proxy executable probe when proxy linkage is enabled so
		// Topology reflects the live proxy status immediately.
		var refreshedProbe *ProxyEnvironmentProbe
		if useProxy {
			p := ProbeProxyEnvironment(dataRoot, savedSettings)
			refreshedProbe = &p
		}
		if scheme.WiredID == "" && scheme.WifiID == "" {
			a.postUI(func() {
				a.busy = false
				a.applyAppSettings(savedSettings)
				if refreshedProbe != nil {
					a.envProbe = *refreshedProbe
				}
				a.onboarding.Open = false
				a.onboarding.Dismissed = true
				if wantStartup {
					a.status = "引导设置已保存；未检测到可用物理网卡，开机自启暂未开启，请先连接网络后重试"
				} else {
					a.status = "引导设置已保存；请先连接有线或 Wi-Fi 后再启用网络路由"
				}
			})
			return
		}

		// Save scheme inside networkRunner to prevent concurrent write races.
		saveScheme := func() error {
			return a.schemeStore.Save(scheme)
		}
		var saveErr error
		if a.networkRunner != nil {
			saveErr = a.networkRunner.Do("保存引导网络方案", saveScheme)
		} else {
			saveErr = saveScheme()
		}
		if saveErr != nil {
			a.postUI(func() {
				a.busy = false
				a.applyAppSettings(savedSettings)
				a.onboarding.Error = "保存网络方案失败：" + saveErr.Error()
				a.status = a.onboarding.Error
			})
			return
		}

		// Non-elevated path: perform ONE unified UAC relaunch that opens the GUI,
		// installs/removes the startup task if requested, and applies the scheme.
		if !snapshot.Elevated {
			args := []string{"--elevated", "--force-apply", "--data-dir", dataRoot}
			if a.startup != nil && wantStartup != currentStartup {
				if wantStartup {
					args = append(args, "--install-startup")
				} else {
					args = append(args, "--remove-startup")
				}
			}
			elevErr := requestElevationArgs(args...)
			savedCopy := scheme
			a.postUI(func() {
				a.busy = false
				a.applyAppSettings(savedSettings)
				if refreshedProbe != nil {
					a.envProbe = *refreshedProbe
				}
				a.scheme = &savedCopy
				a.wired = savedCopy.WiredName
				a.wifi = savedCopy.WifiName
				a.manualSingleNIC = savedCopy.WifiID == ""
				a.autoApply = savedCopy.StartOnLogin
				if ed := a.ensureEgressEditor(); ed != nil {
					_ = ed.AdoptApplied(savedCopy.DefaultEgress)
				}
				a.syncAdapterChoices()
				a.onboarding.Open = false
				a.onboarding.Dismissed = true
				a.switchPage(pageTopology)
				if elevErr != nil {
					a.status = "方案已保存，但未启动管理员授权：" + elevErr.Error()
					return
				}
				a.status = "方案已保存；请在 UAC 中确认管理员授权以完成启用"
				a.quit()
			})
			return
		}

		// Elevated path: apply OS startup toggle first (serialized before applyMode)
		// and only persist StartOnLogin=true once readback confirms success.
		startupFinal := currentStartup
		startupNote := ""
		if a.startup != nil && wantStartup != currentStartup {
			a.startupMu.Lock()
			setErr := a.startup.SetEnabled(wantStartup)
			cur, readErr := a.startup.Enabled()
			a.startupMu.Unlock()
			if setErr == nil && readErr == nil && cur == wantStartup {
				startupFinal = cur
				scheme.StartOnLogin = cur
				if a.networkRunner != nil {
					_ = a.networkRunner.Do("更新引导开机启动状态", func() error {
						return a.schemeStore.Save(scheme)
					})
				} else {
					_ = a.schemeStore.Save(scheme)
				}
			} else if setErr != nil {
				startupNote = "开机自启设置失败：" + setErr.Error()
			} else if readErr != nil {
				startupNote = "开机自启状态读取失败：" + readErr.Error()
			} else {
				startupNote = "开机自启读回不一致，请检查系统启动设置"
			}
		}

		savedCopy := scheme
		usable := hasUsableLine(snapshot, savedCopy)
		a.postUI(func() {
			a.busy = false
			a.applyAppSettings(savedSettings)
			if refreshedProbe != nil {
				a.envProbe = *refreshedProbe
			}
			a.startupEnabled = startupFinal
			a.scheme = &savedCopy
			a.wired = savedCopy.WiredName
			a.wifi = savedCopy.WifiName
			a.manualSingleNIC = savedCopy.WifiID == ""
			a.autoApply = startupFinal
			if ed := a.ensureEgressEditor(); ed != nil {
				_ = ed.AdoptApplied(savedCopy.DefaultEgress)
			}
			a.syncAdapterChoices()
			a.syncStartupMenu()
			a.onboarding.Open = false
			a.onboarding.Dismissed = true
			a.switchPage(pageTopology)
			if !usable {
				if startupNote != "" {
					a.status = "引导配置已保存，联网后将自动生效；" + startupNote
				} else {
					a.status = "引导配置已保存，联网后将自动生效"
				}
				return
			}
			a.applyMode("split")
			if startupNote != "" && a.busy {
				a.status = "正在应用方案…（" + startupNote + "）"
			} else if startupNote != "" {
				a.status = a.status + "；" + startupNote
			}
		})
	}
	if a.win == nil {
		run()
		return
	}
	go run()
}

// onboardingWizardView renders the full-window 3-step foolproof setup wizard.
func (a *App) onboardingWizardView(c *ui.Context, bar ui.TitleBar) {
	width, _ := c.Size()
	compact := width < 920
	padX := float32(28)
	if compact {
		padX = 16
	}

	root := ui.Column(c).Fill()
	root.Draw(func(p *ui.Painter, r ui.Rect) { drawAmbient(p, r, c.Vibrancy(), a.overlayAlpha()) })
	root.Children(func() {
		// Draggable top chrome
		topH := float32(barHeight)
		if bar.Left > 0 {
			topH = max(topH, bar.Height+10)
		}
		ui.Row(c).FillWidth().Height(topH).Shrink(0).Padding(0, 16+bar.Right, 0, padX+bar.Left).
			Gap(10).AlignItems(ui.Center).DragWindow().Children(func() {
			ui.Box(c).Size(28, 28).Radius(8).Center().
				LinearGradient(ui.LinearGradient{Angle: 135, From: teal, To: blue}).Children(func() {
				ui.Image(c, logo).Width(18).Height(18)
			})
			ui.Text(c, "Net Router · 快速配置向导").FontSize(fontHeading).Bold().SingleLine().Grow(1).MinWidth(0)
			ui.Button(c, "跳过引导").Height(30).Radius(8).Shrink(0).Disabled(a.busy).OnClick(a.skipOnboardingWizard)
		})

		// Centered wizard container (max-width 900px) so large monitors have
		// balanced proportions instead of edge-to-edge stretched cards.
		sidePad := max(padX, (width-900)/2)
		wizardContainer := func(paddingTop, paddingBottom float32, body func()) {
			ui.Column(c).FillWidth().Shrink(0).Padding(paddingTop, sidePad, paddingBottom, sidePad).Gap(12).Children(body)
		}

		// Step indicator bar
		wizardContainer(6, 12, func() {
			ui.Row(c).FillWidth().Gap(10).AlignItems(ui.Center).Children(func() {
				stepLabels := []string{"1. 确认主线路", "2. 选择工作模式", "3. 启动与生效"}
				for idx, label := range stepLabels {
					idx, label := idx, label
					active := a.onboarding.Step == idx
					done := a.onboarding.Step > idx
					col := muted
					bg := panel.Alpha(0.6)
					border := line
					if active {
						col = teal
						bg = teal.Alpha(0.14)
						border = teal.Alpha(0.55)
					} else if done {
						col = blue
						bg = blue.Alpha(0.10)
						border = blue.Alpha(0.35)
					}
					stepPill := ui.Row(c).Grow(1).Padding(8, 12).Gap(8).Radius(10).
						Background(bg).Border(1, border).Center().Cursor(ui.CursorPointer).
						OnClick(func() {
							a.onboarding.Step = idx
						})
					stepPill.Children(func() {
						if done {
							ui.Icon(c, iconCheck).Size(14, 14).TextColor(col).Shrink(0)
						} else {
							statusLed(c, col, 6)
						}
						ui.Text(c, label).FontSize(fontSmall).Bold().TextColor(col).SingleLine()
					})
				}
			})
		})

		// Scrollable step body
		ui.Scroll(c).FillWidth().Grow(1).MinHeight(0).Label("配置向导内容区").Children(func() {
			ui.Column(c).FillWidth().Padding(4, sidePad, 16, sidePad).Gap(14).Children(func() {
				switch a.onboarding.Step {
				case onboardingStepNICs:
					a.onboardingStepNICsBody(c)
				case onboardingStepMode:
					a.onboardingStepModeBody(c)
				default:
					a.onboardingStepStartupBody(c)
				}
			})
		})

		// Pinned footer navigation bar
		ui.Box(c).FillWidth().Height(1).Background(line.Alpha(0.7))
		if a.onboarding.Error != "" {
			wizardContainer(8, 0, func() {
				ui.Row(c).FillWidth().Gap(8).AlignItems(ui.Center).Children(func() {
					ui.Icon(c, iconWarning).Size(14, 14).TextColor(danger).Shrink(0)
					ui.Text(c, a.onboarding.Error).FontSize(fontSmall).TextColor(danger).Grow(1).MinWidth(0)
				})
			})
		}
		wizardContainer(12, 16, func() {
			ui.Row(c).FillWidth().Gap(10).AlignItems(ui.Center).Children(func() {
				if a.onboarding.Step > onboardingStepNICs {
					ui.Button(c, "上一步").Height(34).Radius(9).Disabled(a.busy).OnClick(func() {
						a.onboarding.Error = ""
						a.onboarding.Step--
					})
				}
				if a.onboarding.Step == onboardingStepNICs {
					ui.Button(c, "刷新网卡").Height(34).Radius(9).Disabled(a.busy).OnClick(func() {
						a.onboarding.Error = ""
						a.refresh()
					})
				}
				ui.Box(c).Grow(1)
				if a.onboarding.Step < onboardingStepStartup {
					primaryButtonState(c, "下一步", a.busy).Height(34).OnClick(func() {
						a.onboarding.Error = ""
						a.onboarding.Step++
					})
				} else {
					primaryButtonState(c, "完成并启用", a.busy).Height(34).OnClick(a.completeOnboardingWizard)
				}
			})
		})
	})
}

func (a *App) onboardingStepNICsBody(c *ui.Context) {
	topo := DetectNetworkTopology(a.snapshot)
	if len(a.onboarding.Order) == 0 && topo.PhysicalCount > 0 {
		a.onboarding.Order = RecommendedPhysicalOrder(a.snapshot)
	}

	headline := "确认本机主线路与出口优先级"
	subtitle := onboardingTopologySummary(topo)
	cardIcon(c, iconLines, headline, subtitle, func() {
		if len(a.onboarding.Order) == 0 {
			ui.Column(c).FillWidth().Padding(14).Gap(8).Radius(10).Background(raised).Border(1, line).Children(func() {
				ui.Text(c, "暂未检测到物理网卡（有线或无线）。请接入网络后点击下方「刷新网卡」。").FontSize(fontSmall).TextColor(warning)
			})
			return
		}
		ui.Column(c).FillWidth().Gap(8).Children(func() {
			for idx, pref := range a.onboarding.Order {
				idx, pref := idx, pref
				a.onboardingNICRow(c, idx, pref, len(a.onboarding.Order))
			}
		})
		if len(a.onboarding.Order) >= 2 {
			ui.Text(c, "提示：排在第 1 位的是默认主线路；当主线路断开或外网不通时，会自动按 #2 → #3 → … 顺延切换，主线路恢复后自动切回。").
				FontSize(fontCaption).TextColor(muted)
		}
	})
}

func onboardingTopologySummary(topo NetworkTopology) string {
	switch {
	case topo.PhysicalCount == 0:
		return "未检测到物理网卡，请连接有线网或 Wi-Fi。"
	case topo.PhysicalCount == 1 && topo.WiFiCount == 1:
		return "检测到仅无线（Wi-Fi）单网卡环境，已直接设为默认主线路。"
	case topo.PhysicalCount == 1:
		return "检测到仅有线单网卡环境，已直接设为默认主线路。"
	case topo.PhysicalCount == 2 && topo.EthernetCount == 1 && topo.WiFiCount == 1:
		return "检测到有线 + Wi-Fi 双网卡。已优先将当前已联网的网卡排在第 1 位，你可以一键切换谁做主线路。"
	default:
		return fmt.Sprintf("检测到 %d 块物理网卡（有线 %d / 无线 %d），请确认主线路与备用顺位，程序将按此顺位自动工作。",
			topo.PhysicalCount, topo.EthernetCount, topo.WiFiCount)
	}
}

func (a *App) onboardingNICRow(c *ui.Context, idx int, pref EgressPreference, total int) {
	ad, err := a.snapshot.Adapter(pref.ID)
	found := err == nil
	osName := pref.Name
	if found && ad.Name != "" {
		osName = ad.Name
	}
	if osName == "" {
		osName = pref.ID
	}
	name := a.adapterDisplayNameByID(pref.ID, osName)
	hasCustomName := a.adapterCustomName(pref.ID) != ""
	kindLabel := "物理网卡"
	if found {
		switch ad.Kind {
		case "Ethernet":
			kindLabel = "有线"
		case "Wi-Fi":
			kindLabel = "无线"
		}
	}
	online := found && ad.Up
	hasDefault := online && egressHasDefaultRoute(a.snapshot, ad.ID)
	stateText, stateColor := "未连接", muted
	if !found {
		stateText, stateColor = "已移除", warning
	} else if hasDefault {
		stateText, stateColor = "已联网", healthyGreen
	} else if online {
		stateText, stateColor = "仅内网（无默认网关）", warning
	}

	ipText := ""
	gwText := ""
	if found {
		if ip := firstUsableAdapterIPv4(ad.Addresses); ip.IsValid() {
			ipText = ip.String()
		}
		if gw, _ := defaultGatewayTarget(a.snapshot, ad.ID); gw.address.IsValid() {
			gwText = gw.address.String()
		}
	}

	isPrimary := idx == 0
	isRenaming := a.renamingAdapterID == pref.ID
	rowBg := raised.Alpha(0.65)
	rowBorder := line
	if isPrimary {
		rowBg = teal.Alpha(0.10)
		rowBorder = teal.Alpha(0.45)
	}
	rowCard := ui.Column(c).FillWidth().Padding(10, 12).Gap(8).Radius(10).
		Background(rowBg).Border(1, rowBorder)
	if !a.busy && total > 1 {
		if payload, ok := ui.Drop[onboardingNICDrag](rowCard); ok && payload.ID != pref.ID {
			a.onboardingMoveTo(payload.ID, idx)
		}
		if _, over := ui.DragOver[onboardingNICDrag](rowCard); over {
			rowCard.Border(1.5, teal)
		}
	}
	rowCard.Children(func() {
		ui.Row(c).FillWidth().Gap(10).AlignItems(ui.Center).Children(func() {
			if total > 1 {
				handle := dragGripHandle(c, "拖拽调整优先级", a.busy)
				if !a.busy {
					handle.Drag(onboardingNICDrag{ID: pref.ID})
				}
			}
			roleBadge := fmt.Sprintf("#%d 备用", idx+1)
			roleColor := muted
			if isPrimary {
				roleBadge = "#1 主线路"
				roleColor = teal
			}
			ui.Row(c).Width(78).Shrink(0).Center().Padding(3, 6).Radius(6).Background(roleColor.Alpha(0.14)).Border(1, roleColor.Alpha(0.35)).Children(func() {
				ui.Text(c, roleBadge).FontSize(fontCaption).Bold().TextColor(roleColor).SingleLine()
			})
			nameTip := name + "\n系统网卡：" + osName
			if found && strings.TrimSpace(ad.Description) != "" {
				nameTip = name + "\n系统网卡：" + osName + "\n" + ad.Description
			}
			ui.Column(c).Grow(1).MinWidth(0).Gap(4).Children(func() {
				ui.Row(c).FillWidth().Gap(6).AlignItems(ui.Center).Tooltip(nameTip).Children(func() {
					ui.Text(c, name).FontSize(fontBody).Bold().SingleLine()
					if name != osName {
						ui.Text(c, "("+osName+")").FontSize(fontCaption).TextColor(muted).SingleLine()
					}
					iconButtonState(c, iconEdit, "自定义网卡名称", a.busy).Width(24).Height(24).Label("自定义网卡名称 · " + name).OnClick(func() {
						if a.renamingAdapterID == pref.ID {
							a.renamingAdapterID = ""
							a.renamingAdapterText = ""
						} else {
							a.renamingAdapterID = pref.ID
							a.renamingAdapterText = a.adapterCustomName(pref.ID)
						}
					})
				})
				ui.Row(c).FillWidth().Wrap().Gap(6).AlignItems(ui.Center).Children(func() {
					ui.Row(c).Shrink(0).Padding(1, 6).Radius(5).Background(panel).Border(1, line).Children(func() {
						ui.Text(c, kindLabel).FontSize(fontCaption).TextColor(muted).SingleLine()
					})
					ui.Row(c).Shrink(0).Padding(1, 6).Radius(5).Background(stateColor.Alpha(0.12)).Children(func() {
						ui.Text(c, stateText).FontSize(fontCaption).TextColor(stateColor).SingleLine()
					})
					meta := ""
					if ipText != "" {
						meta = "IP " + ipText
					}
					if gwText != "" {
						if meta != "" {
							meta += " · "
						}
						meta += "网关 " + gwText
					}
					if meta != "" {
						ui.Text(c, meta).FontSize(fontCaption).TextColor(muted).SingleLine()
					}
				})
			})
			if total > 1 {
				if isPrimary {
					ui.Row(c).Width(104).Height(28).Shrink(0).Center().Radius(7).
						Background(teal.Alpha(0.10)).Children(func() {
						ui.Text(c, "当前主线路").FontSize(fontCaption).TextColor(teal).SingleLine()
					})
				} else {
					ui.Button(c, "设为主线路").Width(104).Height(28).Radius(7).Shrink(0).Disabled(a.busy).OnClick(func() {
						a.onboardingSetPrimary(pref.ID)
					})
				}
				iconButtonState(c, iconUp, "上移", a.busy || idx == 0).Label("上移 · " + name).OnClick(func() {
					a.onboardingMove(pref.ID, -1)
				})
				iconButtonState(c, iconDown, "下移", a.busy || idx == total-1).Label("下移 · " + name).OnClick(func() {
					a.onboardingMove(pref.ID, 1)
				})
			}
		})
		if isRenaming {
			ui.Row(c).FillWidth().Wrap().Gap(8).AlignItems(ui.Center).Padding(2, 0, 0, 0).Children(func() {
				input := ui.TextInput(c, &a.renamingAdapterText).
					Label("自定义名称").
					Placeholder("输入自定义名称，留空恢复系统名「" + osName + "」").
					Grow(1).MinWidth(180)
				if input.Submitted() && !a.busy {
					a.setAdapterCustomName(pref.ID, a.renamingAdapterText)
				}
				primaryButton(c, "保存").Height(28).Shrink(0).Disabled(a.busy).OnClick(func() {
					a.setAdapterCustomName(pref.ID, a.renamingAdapterText)
				})
				if hasCustomName {
					ui.Button(c, "还原默认").Height(28).Radius(8).Shrink(0).Disabled(a.busy).OnClick(func() {
						a.setAdapterCustomName(pref.ID, "")
					})
				}
				ui.Button(c, "取消").Height(28).Radius(8).Shrink(0).OnClick(func() {
					a.renamingAdapterID = ""
					a.renamingAdapterText = ""
				})
			})
		}
	})
}

func (a *App) onboardingStepModeBody(c *ui.Context) {
	cardIcon(c, iconSliders, "选择适合你的工作模式", "Net Router 不修改外部代理软件配置，支持纯路由模式或高优先级透明网关分流。", func() {
		a.onboardingModeOptionCard(
			c,
			!a.onboarding.UseProxy,
			"通用网络路由",
			"不依赖代理软件",
			teal,
			"专注管理本机多网卡主备优先级、故障自动切换、按域名/IP/网段指定出口以及与 VPN 共存。",
			func() { a.onboarding.UseProxy = false },
		)
		proxyHint := "推荐 · 允许代理软件保持 TUN 开启"
		proxyColor := blue
		if a.envProbe.ExecutablePath != "" || a.envProbe.ControllerOK {
			proxyHint = "检测到本机已安装代理程序 · 零侵入透明接管"
		}
		a.onboardingModeOptionCard(
			c,
			a.onboarding.UseProxy,
			"通用路由 + 高优先级透明网关分流",
			proxyHint,
			proxyColor,
			"独立虚拟网卡与内置真实 IP DNS（NRPT）优先于代理 TUN 接管流量，按程序/域名/VPN 分流后将代理流量转给本机代理软件，无需修改代理配置。",
			func() { a.onboarding.UseProxy = true },
		)
	})
}

func (a *App) onboardingModeOptionCard(c *ui.Context, selected bool, title, badge string, accent ui.Color, desc string, onClick func()) {
	bg := raised.Alpha(0.55)
	borderW := float32(1)
	borderC := line
	if selected {
		bg = accent.Alpha(0.11)
		borderW = 1.5
		borderC = accent.Alpha(0.65)
	}
	box := ui.Column(c).FillWidth().Padding(14, 16).Gap(6).Radius(12).
		Background(bg).Border(borderW, borderC).Cursor(ui.CursorPointer).OnClick(onClick)
	box.Children(func() {
		ui.Row(c).FillWidth().Wrap().Gap(10).AlignItems(ui.Center).Children(func() {
			if selected {
				ui.Row(c).Size(18, 18).Radius(9).Center().Background(accent).Shrink(0).Children(func() {
					ui.Icon(c, iconCheck).Size(12, 12).TextColor(deep)
				})
			} else {
				ui.Box(c).Size(18, 18).Radius(9).Border(1.5, muted.Alpha(0.55)).Background(ui.Transparent).Shrink(0)
			}
			ui.Text(c, title).FontSize(fontHeading).Bold().TextColor(ink).SingleLine()
			badgeBg := raised
			badgeText := muted
			if selected {
				badgeBg = accent.Alpha(0.16)
				badgeText = accent
			}
			ui.Row(c).Shrink(0).Padding(2, 8).Radius(6).Background(badgeBg).Border(1, badgeText.Alpha(0.28)).Children(func() {
				ui.Text(c, badge).FontSize(fontCaption).TextColor(badgeText).SingleLine()
			})
		})
		ui.Text(c, desc).FontSize(fontSmall).TextColor(muted)
	})
}

func (a *App) onboardingStepStartupBody(c *ui.Context) {
	cardIcon(c, iconPower, "启动选项与一键启用", "点击「完成并启用」将一次性保存网络方案、网卡优先级与应用设置。", func() {
		ui.Checkbox(c, &a.onboarding.StartOnLogin, "开机自启（登录系统后自动启动）").Disabled(a.startup == nil)
		ui.Checkbox(c, &a.onboarding.AutoApply, "启动时自动应用已保存的网络方案")
		ui.Checkbox(c, &a.onboarding.SilentStart, "静默启动（启动后隐藏到系统托盘）")

		primaryLabel := "未检测到物理网卡"
		var backups []string
		for idx, pref := range a.onboarding.Order {
			osName := pref.Name
			if ad, err := a.snapshot.Adapter(pref.ID); err == nil && ad.Name != "" {
				osName = ad.Name
			}
			label := a.adapterDisplayNameByID(pref.ID, osName)
			if idx == 0 {
				primaryLabel = label
			} else {
				backups = append(backups, fmt.Sprintf("#%d %s", idx+1, label))
			}
		}
		backupText := "无（单网卡模式）"
		if len(backups) > 0 {
			backupText = strings.Join(backups, " → ")
		}
		modeText := "通用网络路由"
		if a.onboarding.UseProxy {
			modeText = "通用路由 + 高优先级透明网关分流"
		}
		var startupFlags []string
		if a.onboarding.StartOnLogin {
			startupFlags = append(startupFlags, "开机自启")
		}
		if a.onboarding.AutoApply {
			startupFlags = append(startupFlags, "启动自动应用方案")
		}
		if a.onboarding.SilentStart {
			startupFlags = append(startupFlags, "静默到托盘")
		}
		startupText := "仅手动启动"
		if len(startupFlags) > 0 {
			startupText = strings.Join(startupFlags, " · ")
		}

		summaryKV := func(k, v string) {
			ui.Row(c).FillWidth().Gap(10).AlignItems(ui.Start).Children(func() {
				ui.Text(c, k).FontSize(fontCaption).TextColor(muted).Width(84).Shrink(0)
				ui.Text(c, v).FontSize(fontSmall).TextColor(ink).Grow(1).MinWidth(0)
			})
		}

		ui.Column(c).FillWidth().Padding(14, 16).Gap(8).Radius(10).Background(raised).Border(1, line).Children(func() {
			ui.Text(c, "配置摘要").FontSize(fontSmall).Bold().TextColor(ink)
			ui.Box(c).FillWidth().Height(1).Background(line.Alpha(0.7))
			summaryKV("默认主线路", primaryLabel)
			summaryKV("备用顺位", backupText)
			summaryKV("工作模式", modeText)
			summaryKV("启动行为", startupText)
		})
	})
}
