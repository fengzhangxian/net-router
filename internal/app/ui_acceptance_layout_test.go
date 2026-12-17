package app

import (
	"fmt"
	"net-router/internal/gateway"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
)

// These acceptance tests render every page at the three window sizes the
// product advertises (800x560, 1180x800, 1440x900) and assert that the page
// chrome, primary action and cards stay inside the window, do not overlap and
// remain reachable through the scroll containers. They intentionally avoid
// touching product code: defects are reported, not fixed here.

func TestPagesLayoutAcrossWindowSizes(t *testing.T) {
	for _, page := range acceptancePages() {
		page := page
		for _, size := range acceptanceLayoutSizes {
			size := size
			t.Run(fmt.Sprintf("%s/%dx%d", page.Title, size.Width, size.Height), func(t *testing.T) {
				a := acceptanceLayoutApp(t)
				a.page = page.Page
				tester := ui.NewTester(a.view, size.Width, size.Height)
				nodes := readLayoutNodes(t, tester)

				assertHeaderLayout(t, nodes, page, size.Width, size.Height)
				assertNoHorizontalOverflow(t, nodes, size.Width)
				assertPrimaryActionReachable(t, tester, page, size.Width, size.Height)

				cards := layoutCards(nodes)
				if len(cards) < page.MinCards {
					t.Fatalf("expected at least %d cards, found %d", page.MinCards, len(cards))
				}
				assertCardsInsideWindow(t, cards, size.Width)
				assertCardsDoNotOverlap(t, cards, page.Title)
				assertIconButtonsNamed(t, nodes)
				assertPageScrollable(t, tester, size.Width, size.Height)
			})
		}
	}
}

// TestSidebarFooterReachableAcrossWindowSizes covers the acceptance gap where
// the minimum 800x560 window clipped the sidebar footer with no way to scroll.
func TestSidebarFooterReachableAcrossWindowSizes(t *testing.T) {
	for _, size := range acceptanceLayoutSizes {
		size := size
		t.Run(fmt.Sprintf("%dx%d", size.Width, size.Height), func(t *testing.T) {
			a := acceptanceLayoutApp(t)
			a.page = pageSettings
			tester := ui.NewTester(a.view, size.Width, size.Height)
			sidebar := layoutSidebarWidth(size.Width)
			for _, text := range []string{"当前模式", "Net Router " + Version, "设置"} {
				layoutEnsureReachable(t, tester, size.Width, size.Height, "sidebar "+text, func(n layoutNode) bool {
					return n.Text == text && n.X < sidebar
				})
			}
			nodes := readLayoutNodes(t, tester)
			scrollers, overflowing := 0, 0
			for _, n := range nodes {
				if n.visible() && n.Flags&layoutFlagScrollY != 0 && n.X+n.W <= sidebar+1 {
					scrollers++
					if n.ContentH > float64(n.H)+1 {
						overflowing++
					}
				}
			}
			if scrollers != 1 {
				t.Fatalf("sidebar must expose exactly one scroll container, found %d", scrollers)
			}
			if size.Height >= 800 && overflowing != 0 {
				t.Fatalf("tall window %dx%d should keep the sidebar unscrolled", size.Width, size.Height)
			}
		})
	}
}

func assertHeaderLayout(t *testing.T, nodes []layoutNode, page acceptancePageCase, width, height int) {
	t.Helper()
	sidebar := layoutSidebarWidth(width)
	titleFound := false
	var titleRect layoutNode
	for _, n := range nodes {
		if !n.visible() || n.Text != page.Title {
			continue
		}
		if n.X >= sidebar-1 && n.Y >= 0 && n.Y < 130 && n.H >= 10 {
			titleFound = true
			titleRect = n
			break
		}
	}
	if !titleFound {
		t.Fatalf("page title %q is not visible in the header", page.Title)
	}
	subtitleFound := false
	for _, n := range nodes {
		if n.visible() && n.Text == page.Subtitle {
			subtitleFound = true
			break
		}
	}
	if !subtitleFound {
		t.Fatalf("page subtitle %q is not visible", page.Subtitle)
	}
	if page.Page == pageSettings {
		save, ok := findText(nodes, "保存设置")
		if !ok {
			t.Fatalf("settings page header has no 保存设置 button")
		}
		if save.Y < 0 || save.Y >= 130 || save.bottom() > 130 {
			t.Fatalf("保存设置 is outside the page header: rect %.1f,%.1f %.1fx%.1f", save.X, save.Y, save.W, save.H)
		}
		if layoutOverlap(titleRect, save, 0) {
			t.Fatalf("page title overlaps the header save button")
		}
	}
}

func findText(nodes []layoutNode, text string) (layoutNode, bool) {
	for _, n := range nodes {
		if n.visible() && n.Text == text {
			return n, true
		}
	}
	return layoutNode{}, false
}

func assertNoHorizontalOverflow(t *testing.T, nodes []layoutNode, width int) {
	t.Helper()
	for _, n := range nodes {
		if !n.visible() {
			continue
		}
		if n.X < -1 || n.right() > float32(width)+1 {
			t.Fatalf("element overflows horizontally: text=%q label=%q rect %.1f,%.1f %.1fx%.1f (window width %d)",
				n.Text, n.Label, n.X, n.Y, n.W, n.H, width)
		}
	}
}

func assertPrimaryActionReachable(t *testing.T, tester *ui.Tester, page acceptancePageCase, width, height int) {
	t.Helper()
	sidebar := layoutSidebarWidth(width)
	match := func(n layoutNode) bool {
		if n.X < sidebar-1 {
			return false
		}
		for _, text := range page.PrimaryTexts {
			if n.Text == text {
				return true
			}
		}
		for _, label := range page.PrimaryLabels {
			if n.Label == label {
				return true
			}
		}
		return false
	}
	layoutEnsureReachable(t, tester, width, height, fmt.Sprintf("primary action on page %q", page.Title), match)
}

func assertCardsInsideWindow(t *testing.T, cards []layoutNode, width int) {
	t.Helper()
	for _, card := range cards {
		if card.X < -1 || card.right() > float32(width)+1 {
			t.Fatalf("card is outside the window width: rect %.1f,%.1f %.1fx%.1f (width %d)",
				card.X, card.Y, card.W, card.H, width)
		}
	}
}

func assertCardsDoNotOverlap(t *testing.T, cards []layoutNode, page string) {
	t.Helper()
	for i := 0; i < len(cards); i++ {
		for j := i + 1; j < len(cards); j++ {
			if layoutOverlap(cards[i], cards[j], 1) {
				t.Fatalf("cards overlap on page %q: a=%.1f,%.1f %.1fx%.1f b=%.1f,%.1f %.1fx%.1f",
					page,
					cards[i].X, cards[i].Y, cards[i].W, cards[i].H,
					cards[j].X, cards[j].Y, cards[j].W, cards[j].H)
			}
		}
	}
}

// assertPageScrollable checks that the page exposes a scroll container and
// that every container with overflowing content can actually be scrolled to
// its end: after scrolling by the full overflow the deepest descendant must
// end within the container.
func assertPageScrollable(t *testing.T, tester *ui.Tester, width, height int) {
	t.Helper()
	nodes := readLayoutNodes(t, tester)
	scrollers := 0
	for i := range nodes {
		if !nodes[i].visible() || nodes[i].Flags&(layoutFlagScrollX|layoutFlagScrollY) == 0 {
			continue
		}
		scrollers++
		if nodes[i].ContentH <= float64(nodes[i].H)+1 {
			continue
		}
		scroll := nodes[i].ContentH - float64(nodes[i].H)
		tester.Scroll(nodes[i].X+nodes[i].W/2, nodes[i].Y+nodes[i].H/2, 0, float32(scroll))
		tester.Frame()
		after := readLayoutNodes(t, tester)
		if i >= len(after) || after[i].Flags&(layoutFlagScrollX|layoutFlagScrollY) == 0 {
			t.Fatalf("scroll container disappeared after scrolling")
		}
		container := after[i]
		maxBottom := container.Y + container.H
		for _, d := range layoutDescendants(after, i) {
			if !after[d].visible() {
				continue
			}
			if after[d].bottom() > maxBottom+1 {
				maxBottom = after[d].bottom()
			}
		}
		if maxBottom > container.Y+container.H+1 {
			t.Fatalf("scroll container content is not reachable: deepest content bottom %.1f > container bottom %.1f (container %.1f,%.1f %.1fx%.1f, content height %.1f)",
				maxBottom, container.Y+container.H, container.X, container.Y, container.W, container.H, container.ContentH)
		}
		return
	}
	if scrollers == 0 {
		t.Fatalf("page has no scroll container")
	}
}

func TestAccessRulesBoardLayoutAcrossWindowSizes(t *testing.T) {
	for _, size := range acceptanceLayoutSizes {
		size := size
		for _, expanded := range []bool{true, false} {
			for _, hiddenTab := range []bool{false, true} {
				expanded, hiddenTab := expanded, hiddenTab
				name := fmt.Sprintf("%dx%d/expanded=%v/hidden=%v", size.Width, size.Height, expanded, hiddenTab)
				t.Run(name, func(t *testing.T) {
					a := acceptanceLayoutApp(t)
					state := adapterBoardState{
						Hidden:    map[string]bool{"id:wifi": true},
						HiddenTab: hiddenTab,
					}
					if expanded {
						state.Expanded = map[string]bool{"id:wired": true, "id:vpn": true, "id:wifi": true}
					}
					a.adapterBoard = state
					tester := ui.NewTester(a.adapterRulesPage, size.Width, size.Height)
					nodes := readLayoutNodes(t, tester)

					assertNoHorizontalOverflow(t, nodes, size.Width)
					var cards []layoutNode
					for _, n := range nodes {
						if n.visible() && strings.HasPrefix(n.Label, "网卡分组 ") {
							cards = append(cards, n)
						}
					}
					expectedCards := 2
					if hiddenTab {
						expectedCards = 1
					}
					if len(cards) != expectedCards {
						t.Fatalf("expected %d adapter cards, found %d", expectedCards, len(cards))
					}
					for _, card := range cards {
						if card.X < -1 || card.right() > float32(size.Width)+1 {
							t.Fatalf("adapter card is outside the window: rect %.1f,%.1f %.1fx%.1f", card.X, card.Y, card.W, card.H)
						}
					}
					assertCardsDoNotOverlap(t, cards, "access rules board")

					columns := boardColumnCount(layoutBoardAvailable(size.Width))
					if size.Width == 1440 && columns != 3 {
						t.Fatalf("1440px board must support 3 columns, got %d", columns)
					}
					if columns > expectedCards {
						columns = expectedCards
					}
					if got := countCardColumns(cards); got != columns {
						t.Fatalf("expected %d card columns at %dpx, found %d (columns=%v)",
							columns, size.Width, got, cardColumns(cards))
					}

					tabs := []string{fmt.Sprintf("未隐藏 %d", 3-countHidden(state.Hidden)), fmt.Sprintf("隐藏 %d", countHidden(state.Hidden))}
					for _, tab := range tabs {
						if _, ok := findText(nodes, tab); !ok {
							t.Fatalf("board tab %q is missing", tab)
						}
					}
					assertIconButtonsNamed(t, nodes)
				})
			}
		}
	}
}

func countHidden(hidden map[string]bool) int {
	n := 0
	for _, hidden := range hidden {
		if hidden {
			n++
		}
	}
	return n
}

func layoutBoardAvailable(width int) float32 {
	sidebar := layoutSidebarWidth(width)
	padding := layoutPagePadding(width)
	return float32(width) - sidebar - 2*padding - 24
}

func cardColumns(cards []layoutNode) []float32 {
	var columns []float32
	for _, card := range cards {
		found := false
		for _, x := range columns {
			if card.X == x {
				found = true
				break
			}
		}
		if !found {
			columns = append(columns, card.X)
		}
	}
	return columns
}

func countCardColumns(cards []layoutNode) int {
	return len(cardColumns(cards))
}

func TestSettingsLayoutAcrossWindowSizes(t *testing.T) {
	minTabCards := []int{2, 2, 2}
	for _, size := range acceptanceLayoutSizes {
		size := size
		t.Run(fmt.Sprintf("%dx%d", size.Width, size.Height), func(t *testing.T) {
			a := acceptanceLayoutApp(t)
			a.page = pageSettings
			tester := ui.NewTester(a.view, size.Width, size.Height)
			for tab, tabTitle := range settingsTabTitles {
				a.settingsTab = tab
				tester.Frame()
				nodes := readLayoutNodes(t, tester)
				assertNoHorizontalOverflow(t, nodes, size.Width)
				cards := layoutCards(nodes)
				if len(cards) < minTabCards[tab] {
					t.Fatalf("tab %q: expected at least %d settings cards, found %d", tabTitle, minTabCards[tab], len(cards))
				}
				assertCardsDoNotOverlap(t, cards, "settings-"+tabTitle)
				assertCardsInsideWindow(t, cards, size.Width)

				save, ok := findText(nodes, "保存设置")
				if !ok {
					t.Fatalf("tab %q: settings header is missing 保存设置", tabTitle)
				}
				if save.Y < 0 || save.bottom() > 130 {
					t.Fatalf("tab %q: 保存设置 is not visible in the page header: rect %.1f,%.1f %.1fx%.1f", tabTitle, save.X, save.Y, save.W, save.H)
				}
				assertIconButtonsNamed(t, nodes)
			}
		})
	}
}

func TestSettingsPinnedHeaderStaysFixedOnScroll(t *testing.T) {
	a := acceptanceLayoutApp(t)
	a.page = pageSettings
	a.settingsTab = settingsTabNetwork
	tester := ui.NewTester(a.view, 800, 560)
	before := readLayoutNodes(t, tester)

	pinnedLabels := []string{"保存设置", "常规", "透明网关", "网络与备份"}
	beforeY := map[string]float32{}
	for _, label := range pinnedLabels {
		node, ok := findText(before, label)
		if !ok {
			t.Fatalf("missing pinned header control %q before scroll", label)
		}
		beforeY[label] = node.Y
	}
	cardBefore, ok := findText(before, "配置备份与恢复")
	if !ok {
		t.Fatal("missing scrollable card before scroll")
	}

	sidebar := layoutSidebarWidth(800)
	scrolled := false
	for _, n := range before {
		if n.visible() && n.Flags&layoutFlagScrollY != 0 && n.X >= sidebar-1 && n.ContentH > float64(n.H)+10 {
			tester.Scroll(n.X+n.W/2, n.Y+n.H/2, 0, 220)
			tester.Frame()
			scrolled = true
			break
		}
	}
	if !scrolled {
		t.Fatal("expected overflowing settings scroll container at 800x560")
	}

	after := readLayoutNodes(t, tester)
	for _, label := range pinnedLabels {
		node, ok := findText(after, label)
		if !ok {
			t.Fatalf("missing pinned header control %q after scroll", label)
		}
		if node.Y != beforeY[label] {
			t.Fatalf("pinned control %q moved on scroll: before Y=%.1f after Y=%.1f", label, beforeY[label], node.Y)
		}
	}
	if cardAfter, ok := findText(after, "配置备份与恢复"); ok && cardAfter.Y >= cardBefore.Y {
		t.Fatalf("settings body did not scroll: card Y before=%.1f after=%.1f", cardBefore.Y, cardAfter.Y)
	}
}

// assertIconButtonsNamed verifies that icon-only buttons expose either a
// label or a tooltip/description through MyGo's accessibility data.
func assertIconButtonsNamed(t *testing.T, nodes []layoutNode) {
	t.Helper()
	icons, unnamed := 0, 0
	for i := range nodes {
		n := nodes[i]
		if !n.visible() || n.Flags&layoutFlagClickable == 0 || n.Text != "" {
			continue
		}
		if !layoutContainsIcon(nodes, i) {
			continue
		}
		icons++
		if n.Label == "" && n.Description == "" {
			unnamed++
			t.Logf("icon button without accessible name at %.1f,%.1f %.1fx%.1f", n.X, n.Y, n.W, n.H)
		}
	}
	if icons == 0 {
		t.Fatalf("expected icon buttons on the page")
	}
	if unnamed > 0 {
		t.Fatalf("%d of %d icon buttons have neither a label nor a tooltip", unnamed, icons)
	}
}

// TestPagesLayoutAndTopologyAll4GatewayStates renders Topology (with and without
// right drawer) and all Settings tabs across all 4 transparent-gateway states at
// compact (800x560) and desktop (1180x800) sizes, verifying zero horizontal
// overflow, truthful strategy/status labels, and zero leftover FlClash/subscription copy.
func TestPagesLayoutAndTopologyAll4GatewayStates(t *testing.T) {
	type stateCase struct {
		name              string
		proxyCoreDisabled bool
		gatewayEnabled    bool
		stats             gateway.Stats
		wantTexts         []string
		wantStrategySub   string
	}
	cases := []stateCase{
		{
			name:              "StateA_GatewayOFF",
			proxyCoreDisabled: true,
			gatewayEnabled:    false,
			stats:             gateway.Stats{},
			wantTexts:         []string{"系统直连", "通用网络路由"},
			wantStrategySub:   "系统路由",
		},
		{
			name:              "StateB_GatewayON_NoUpstream",
			proxyCoreDisabled: false,
			gatewayEnabled:    true,
			stats:             gateway.Stats{Running: true, AdapterName: "NetRouter", TunnelIP: "198.19.0.1", UpstreamProxy: ""},
			wantTexts:         []string{"代理内核", "未检测到上游代理"},
			wantStrategySub:   "系统路由",
		},
		{
			name:              "StateC_GatewayON_Tier1_SOCKS5",
			proxyCoreDisabled: false,
			gatewayEnabled:    true,
			stats:             gateway.Stats{Running: true, AdapterName: "NetRouter", TunnelIP: "198.19.0.1", NRPTActive: true, UpstreamProxy: "127.0.0.1:7890"},
			wantTexts:         []string{"代理内核", "透明网关接管", "127.0.0.1:7890"},
			wantStrategySub:   "智能分流",
		},
		{
			name:              "StateD_GatewayON_Tier2_ProxyTUN",
			proxyCoreDisabled: false,
			gatewayEnabled:    true,
			stats:             gateway.Stats{Running: true, AdapterName: "NetRouter", TunnelIP: "198.19.0.1", NRPTActive: true, UpstreamProxy: "TUN:MetaTUN"},
			wantTexts:         []string{"代理内核", "透明网关接管", "MetaTUN"},
			wantStrategySub:   "智能分流",
		},
	}

	forbidden := []string{"flclash", "clash", "mihomo", "订阅源", "订阅更新"}
	sizes := []struct{ W, H int }{{800, 560}, {1180, 800}}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			prevHook := activeGatewayStatsTestHook
			activeGatewayStatsTestHook = func(string) (gateway.Stats, bool) {
				return tc.stats, true
			}
			defer func() { activeGatewayStatsTestHook = prevHook }()

			a := acceptanceLayoutApp(t)
			a.proxyCoreDisabled = tc.proxyCoreDisabled
			a.gatewayEnabled = tc.gatewayEnabled
			a.appSettings.ProxyCoreDisabled = tc.proxyCoreDisabled
			a.appSettings.GatewayEnabled = tc.gatewayEnabled
			a.topo.cachedGraphValid = false

			g := a.BuildFlowGraph()
			if !strings.Contains(g.Environment.StrategyTitle, tc.wantStrategySub) {
				t.Fatalf("StrategyTitle = %q, want substring %q", g.Environment.StrategyTitle, tc.wantStrategySub)
			}

			for _, sz := range sizes {
				// 1. Topology view + Proxy drawer open
				a.page = pageTopology
				a.topo.DrawerOpen = !tc.proxyCoreDisabled
				a.topo.SelectedNodeID = topoNodeProxy
				tester := ui.NewTester(a.view, sz.W, sz.H)
				nodes := readLayoutNodes(t, tester)
				assertNoHorizontalOverflow(t, nodes, sz.W)
				joined := strings.Join(tester.Texts(), "\n")
				lower := strings.ToLower(joined)
				for _, bad := range forbidden {
					if strings.Contains(lower, bad) {
						t.Fatalf("topology %dx%d rendered forbidden legacy text %q:\n%s", sz.W, sz.H, bad, joined)
					}
				}
				if sz.W >= 1180 {
					for _, want := range tc.wantTexts {
						if !strings.Contains(joined, want) {
							t.Fatalf("topology %dx%d missing expected text %q:\n%s", sz.W, sz.H, want, joined)
						}
					}
				}

				// 2. All 3 Settings tabs
				a.page = pageSettings
				for tab := range settingsTabTitles {
					a.settingsTab = tab
					tester.Frame()
					sNodes := readLayoutNodes(t, tester)
					assertNoHorizontalOverflow(t, sNodes, sz.W)
					sLower := strings.ToLower(strings.Join(tester.Texts(), "\n"))
					for _, bad := range forbidden {
						if strings.Contains(sLower, bad) {
							t.Fatalf("settings tab %d (%dx%d) rendered forbidden legacy text %q", tab, sz.W, sz.H, bad)
						}
					}
				}
			}
		})
	}
}

// TestModeCardStatusOceanSkinAndFailover verifies UI P1 #3:
// switching to the "ocean" skin (where Accent == Blue) must never mislabel
// healthy split/routing modes as "直连中", and split->wired failover or
// gateway startup errors must report accurate badges.
func TestModeCardStatusOceanSkinAndFailover(t *testing.T) {
	defer applySkin(skinByID("nebula"))
	applySkin(skinByID("ocean"))

	a := acceptanceLayoutApp(t)
	a.uiTheme = "ocean"
	a.proxyCoreDisabled = false
	a.gatewayEnabled = true
	a.scheme = &DesktopScheme{Mode: "split", Enabled: true, WiredID: "wired", WiredName: "Ethernet", WifiID: "wifi", WifiName: "WLAN"}

	prevHook := activeGatewayStatsTestHook
	defer func() { activeGatewayStatsTestHook = prevHook }()

	// 1. Healthy split with active upstream -> "运行中" (not "直连中" under ocean skin)
	activeGatewayStatsTestHook = func(string) (gateway.Stats, bool) {
		return gateway.Stats{Running: true, UpstreamProxy: "127.0.0.1:7890"}, true
	}
	a.effectiveMode = "split"
	if mode, badge, _ := a.modeCardStatus(); mode != "智能分流" || badge != "运行中" {
		t.Fatalf("ocean healthy split = (%q, %q), want (智能分流, 运行中)", mode, badge)
	}

	// 2. Split failed over to wired -> "已切回"
	a.effectiveMode = "wired"
	if mode, badge, _ := a.modeCardStatus(); mode != "智能分流" || badge != "已切回" {
		t.Fatalf("split->wired failover = (%q, %q), want (智能分流, 已切回)", mode, badge)
	}

	// 3. Gateway startup error -> "异常"
	activeGatewayStatsTestHook = func(string) (gateway.Stats, bool) {
		return gateway.Stats{Running: false, LastError: "wintun init failed"}, true
	}
	if mode, badge, _ := a.modeCardStatus(); mode != "透明网关异常" || badge != "异常" {
		t.Fatalf("gateway fault = (%q, %q), want (透明网关异常, 异常)", mode, badge)
	}

	// 4. Intentional wired mode -> "直连中", wired->wifi failover -> "已切回"
	a.scheme.Mode = "wired"
	a.effectiveMode = "wired"
	if mode, badge, _ := a.modeCardStatus(); mode != "主线路直连" || badge != "直连中" {
		t.Fatalf("intentional wired = (%q, %q), want (主线路直连, 直连中)", mode, badge)
	}
	a.effectiveMode = "wifi"
	if mode, badge, _ := a.modeCardStatus(); mode != "仅无线（直连）" || badge != "已切回" {
		t.Fatalf("wired->wifi failover = (%q, %q), want (仅无线（直连）, 已切回)", mode, badge)
	}
}

// TestNetMonitorNoHorizontalOverflowAcrossSizes verifies UI P0 #2:
// Network Monitor must stay within window width with zero horizontal overflow
// across compact (800), mid (960, 1080), and desktop (1180, 1440) widths.
func TestNetMonitorNoHorizontalOverflowAcrossSizes(t *testing.T) {
	a := acceptanceLayoutApp(t)
	a.page = pageMonitor
	mon := a.ensureNetMonitor()
	mon.ObserveConnection(1234, "TCP", netip.MustParseAddr("192.168.30.10"), 51000, netip.MustParseAddr("142.250.190.4"), 443, time.Now())
	mon.ObserveDNS(1234, "www.google.com", []netip.Addr{netip.MustParseAddr("142.250.190.4")}, "DNS", time.Now())
	mon.ObserveConnection(1234, "TCP", netip.MustParseAddr("192.168.30.10"), 51001, netip.MustParseAddr("142.250.190.4"), 443, time.Now())

	widths := []struct{ W, H int }{{800, 560}, {960, 700}, {1080, 760}, {1180, 800}, {1440, 900}}
	for _, sz := range widths {
		for _, mode := range []int{netMonViewByProgram, netMonViewDetails} {
			a.netMonUI.Tab = netMonTabLive
			a.netMonUI.ViewMode = mode
			tester := ui.NewTester(a.view, sz.W, sz.H)
			nodes := readLayoutNodes(t, tester)
			assertNoHorizontalOverflow(t, nodes, sz.W)
		}
	}
}
