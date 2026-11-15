package app

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/egoist/mygo/ui"
	"net-router/internal/network"
)

func TestAdapterBoardOfflineIdentityAndSources(t *testing.T) {
	snapshot := network.Snapshot{Adapters: []network.Adapter{{ID: "new", Name: "VPN", Up: true}}, Routes: []network.Route{{InterfaceID: "new", InterfaceName: "VPN", Prefix: "10.0.0.0/8"}}}
	rules := []RouteRule{{ID: "old-rule", TargetID: "old", TargetName: "VPN", Match: "intranet.example"}, {ID: "legacy", TargetName: "VPN", Match: "legacy.example"}}
	groups := buildAdapterBoard(snapshot, rules)
	if len(groups) != 2 || !groups[0].Adapter.Up || groups[1].Adapter.Up || groups[1].Adapter.ID != "old" {
		t.Fatalf("incorrect offline identity: %+v", groups)
	}
	if len(groups[0].Rules) != 1 || len(groups[0].Routes) != 1 || len(groups[1].Rules) != 1 {
		t.Fatalf("incorrect assignment: %+v", groups)
	}
	filtered := filterAdapterBoard(groups, "INTRANET", "用户规则")
	if len(filtered) != 1 || len(filtered[0].Rules) != 1 || len(filtered[0].Routes) != 0 {
		t.Fatalf("filter: %+v", filtered)
	}
}

func TestAdapterBoardAssignmentsAreExactAtomicUndoableDrafts(t *testing.T) {
	a := newRuleEditTestApp(t)
	a.snapshot = testNetworkSnapshot()
	if err := a.LoadRuleDraft(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(a.ruleStore.Path())
	if err != nil {
		t.Fatal(err)
	}
	nic := a.snapshot.Adapters[0]
	if _, err = a.assignAdapterBoard(nil, "10.0.0.0", nic); err != nil {
		t.Fatal(err)
	}
	if len(a.routeRules) != 1 || a.routeRules[0].Match != "10.0.0.0/32" {
		t.Fatalf("IP expanded: %+v", a.routeRules)
	}
	id := a.routeRules[0].ID
	offline := network.Adapter{ID: "offline", Name: "Remote Link", IfType: 53, Tunnel: true, Kind: "Virtual"}
	if _, err = a.assignAdapterBoard([]string{id, "gone"}, "", offline); err == nil {
		t.Fatal("stale batch accepted")
	}
	if a.routeRules[0].TargetID != nic.ID {
		t.Fatal("partial mutation escaped")
	}
	if _, err = a.assignAdapterBoard([]string{id}, "", offline); err != nil {
		t.Fatal(err)
	}
	if a.routeRules[0].TargetID != "offline" {
		t.Fatal("offline assignment missing")
	}
	if err = a.UndoRuleEdit(); err != nil {
		t.Fatal(err)
	}
	if a.routeRules[0].TargetID != nic.ID {
		t.Fatal("undo failed")
	}
	after, err := os.ReadFile(a.ruleStore.Path())
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("assignment changed live configuration")
	}
	if err = a.DiscardRuleDraft(); err != nil {
		t.Fatal(err)
	}
	if len(a.routeRules) != 0 {
		t.Fatal("discard failed")
	}
}

func TestAdapterBoardTargetEligibility(t *testing.T) {
	for _, adapter := range []network.Adapter{
		{ID: "flclash", Name: "FlClash", Kind: "Virtual"},
		{ID: "mihomo", Name: "Meta Tunnel", Kind: "Virtual"},
		{ID: "lo", Name: "Loopback Pseudo-Interface 1", Kind: "Virtual"},
		{ID: "unknown", Name: "新虚拟网卡", Kind: "Virtual"},
		{ID: "", Name: "", Kind: "Ethernet"},
	} {
		if isAdapterBoardTarget(adapter) {
			t.Fatalf("accepted unusable target %+v", adapter)
		}
	}
	for _, adapter := range []network.Adapter{
		{ID: "eth", Name: "以太网", Kind: "Ethernet"},
		{ID: "wifi", Name: "Wi-Fi", Kind: "Wi-Fi"},
		{ID: "ovpn", Name: "Private Link", IfType: 53, Tunnel: true, Kind: "Virtual"},
		{ID: "ts", Name: "Remote Link", IfType: 53, Tunnel: true, Kind: "Virtual"},
	} {
		if !isAdapterBoardTarget(adapter) {
			t.Fatalf("rejected usable target %+v", adapter)
		}
	}
	a := newRuleEditTestApp(t)
	a.snapshot = testNetworkSnapshot()
	a.snapshot.Adapters = append(a.snapshot.Adapters, network.Adapter{ID: "flclash", Name: "FlClash", Kind: "Virtual", IfType: 53, Tunnel: true, Up: true, Addresses: []string{"198.18.0.1/30"}})
	a.adapterBoard.IsManagedTunnel = func(adapter network.Adapter) bool { return adapter.ID == "flclash" }
	a.snapshot.Routes = []network.Route{{InterfaceID: "flclash", InterfaceName: "FlClash", Prefix: "0.0.0.0/1"}}
	if _, err := a.assignAdapterBoard(nil, "10.1.2.3", a.snapshot.Adapters[2]); err == nil {
		t.Fatal("bound a rule to the proxy TUN")
	}
	a.adapterBoard.Expanded = map[string]bool{"id:flclash": true}
	tester := ui.NewTester(a.adapterRulesPage, 1180, 860)
	if !strings.Contains(strings.Join(tester.Texts(), "\n"), "不可作为出口") {
		t.Fatal("proxy TUN card lacks the read-only notice")
	}
}

func TestAdapterBoardHidesDriverLayerAdaptersByDefault(t *testing.T) {
	a := newRuleEditTestApp(t)
	a.snapshot = testNetworkSnapshot()
	a.snapshot.Adapters = append(a.snapshot.Adapters,
		network.Adapter{ID: "wfp", Name: "WLAN-WFP Native MAC Layer LightWeight Filter-0000", Kind: "Ethernet", Up: true},
		network.Adapter{ID: "qos", Name: "本地连接* 6-QoS Packet Scheduler-0000", Kind: "Ethernet", Up: true},
		network.Adapter{ID: "blank", Name: "本地连接 9", Kind: "Ethernet", Up: true},
	)
	tester := ui.NewTester(a.adapterRulesPage, 1180, 860)
	for _, key := range []string{"wfp", "qos", "blank"} {
		if _, ok := tester.Find("网卡分组 id:" + key); ok {
			t.Fatalf("driver-layer adapter %s shown by default", key)
		}
	}
	a.adapterBoard.ShowAll = true
	tester = ui.NewTester(a.adapterRulesPage, 1180, 860)
	for _, key := range []string{"wfp", "qos", "blank"} {
		if _, ok := tester.Find("网卡分组 id:" + key); !ok {
			t.Fatalf("show-all did not reveal %s", key)
		}
	}
}

func TestAdapterBoardHidesUnrelatedOfflineAdaptersByDefault(t *testing.T) {
	a := newRuleEditTestApp(t)
	a.snapshot = testNetworkSnapshot()
	a.snapshot.Adapters = append(a.snapshot.Adapters, network.Adapter{ID: "stale", Name: "旧网卡", Kind: "Ethernet"})
	tester := ui.NewTester(a.adapterRulesPage, 1180, 860)
	if _, ok := tester.Find("网卡分组 id:stale"); ok {
		t.Fatal("unrelated offline adapter shown by default")
	}
	if _, ok := tester.Find("网卡分组 id:nic-1"); !ok {
		t.Fatal("online adapter hidden")
	}
	if err := tester.Click("显示全部网卡"); err != nil {
		t.Fatal(err)
	}
	if _, ok := tester.Find("网卡分组 id:stale"); !ok {
		t.Fatal("offline adapter not revealed")
	}
}

func TestAdapterBoardIsUsableInSmallWindow(t *testing.T) {
	a := newRuleEditTestApp(t)
	a.snapshot = testNetworkSnapshot()
	for _, name := range []string{"nic-3", "nic-4", "nic-5", "nic-6"} {
		a.snapshot.Adapters = append(a.snapshot.Adapters, network.Adapter{ID: name, Name: name, Up: true})
	}
	if err := a.LoadRuleDraft(); err != nil {
		t.Fatal(err)
	}
	a.adapterBoard.NewTarget = "example.org"
	tester := ui.NewTester(a.adapterRulesPage, 800, 560)
	// Groups start collapsed so the whole board fits without paging.
	for _, label := range []string{"网卡看板", "规则列表", "拖动新目标", "展开全部网卡", "排序：", "拖动目标换网卡 · 点 + 新增"} {
		if !strings.Contains(strings.Join(tester.Texts(), "\n"), label) {
			t.Fatalf("small window missing %q", label)
		}
	}
	if _, ok := tester.Find("添加目标到此网卡"); ok {
		t.Fatal("groups must default to collapsed")
	}
	if box, ok := tester.Find("网卡分组 id:nic-1"); !ok || box.X+box.W > 800 {
		t.Fatalf("card outside window: %+v", box)
	}
	if err := tester.Click("展开或收起这张网卡的分组；收起后仍可接收拖入的目标"); err != nil {
		t.Fatal(err)
	}
	if len(a.adapterBoard.Expanded) != 1 {
		t.Fatalf("per-card toggle did not record a group: %+v", a.adapterBoard.Expanded)
	}
	if _, ok := tester.Find("添加目标到此网卡"); !ok {
		t.Fatal("expanded card did not render its action row")
	}
	if err := tester.Click("展开全部网卡"); err != nil {
		t.Fatal(err)
	}
	if err := tester.Click("收起全部网卡"); err != nil {
		t.Fatal(err)
	}
	if _, ok := tester.Find("添加目标到此网卡"); ok {
		t.Fatal("collapsed cards still render their action row")
	}
	if err := tester.Click("展开全部网卡"); err != nil {
		t.Fatal(err)
	}
	if _, ok := tester.Find("添加目标到此网卡"); !ok {
		t.Fatal("expand all did not restore cards")
	}
	if err := tester.Click("隐藏此网卡；可从顶部“隐藏”分组恢复"); err != nil {
		t.Fatal(err)
	}
	if !a.adapterBoard.Hidden["id:nic-1"] {
		t.Fatal("hide icon did not hide the group")
	}
	if _, ok := tester.Find("网卡分组 id:nic-1"); ok {
		t.Fatal("hidden group still rendered")
	}
	if err := tester.Click("隐藏 1"); err != nil {
		t.Fatal(err)
	}
	if !a.adapterBoard.HiddenTab {
		t.Fatal("hidden tab did not switch")
	}
	if _, ok := tester.Find("网卡分组 id:nic-1"); !ok {
		t.Fatal("hidden tab did not list the hidden group")
	}
	if err := tester.Click("显示此网卡；重新放回未隐藏分组"); err != nil {
		t.Fatal(err)
	}
	if a.adapterBoard.Hidden["id:nic-1"] {
		t.Fatal("show icon did not restore the group to the board")
	}
	visibleTab := fmt.Sprintf("未隐藏 %d", len(a.boardScopedGroups()))
	if err := tester.Click(visibleTab); err != nil {
		t.Fatal(err)
	}
	if _, ok := tester.Find("网卡分组 id:nic-1"); !ok {
		t.Fatal("restored group missing from the visible tab")
	}
}

func TestAdapterBoardDragAndOfflinePolicy(t *testing.T) {
	a := newRuleEditTestApp(t)
	a.snapshot = testNetworkSnapshot()
	if err := a.LoadRuleDraft(); err != nil {
		t.Fatal(err)
	}
	a.adapterBoard.NewTarget = "10.20.30.40"
	tester := ui.NewTester(a.adapterRulesPage, 1180, 860)
	source, ok := tester.Find("拖动新目标")
	if !ok {
		t.Fatal("source missing")
	}
	target, ok := tester.Find("网卡分组 id:nic-2")
	if !ok {
		t.Fatal("target missing")
	}
	tester.Press(source.X+10, source.Y+10)
	tester.Move(source.X+30, source.Y+30)
	tester.Move(target.X+20, target.Y+20)
	tester.Release(target.X+20, target.Y+20)
	if len(a.routeRules) != 1 || a.routeRules[0].TargetID != "nic-2" {
		t.Fatalf("drop failed: %+v, %s", a.routeRules, a.ruleFormError)
	}
	id := a.routeRules[0].ID
	if _, err := a.setAdapterBoardOffline([]string{id}, "backup", a.snapshot.Adapters[1]); err == nil {
		t.Fatal("same backup accepted")
	}
	if _, err := a.setAdapterBoardOffline([]string{id}, "backup", a.snapshot.Adapters[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := a.assignAdapterBoard([]string{id}, "", a.snapshot.Adapters[0]); err == nil {
		t.Fatal("moved primary onto backup")
	}
	if _, err := a.setAdapterBoardOffline([]string{id}, "default", network.Adapter{}); err != nil {
		t.Fatal(err)
	}
	if a.routeRules[0].FallbackID != "" || a.routeRules[0].OfflinePolicy != "default" {
		t.Fatal("stale fallback retained")
	}
}

func TestAdapterBoardMovesChipOntoCollapsedCard(t *testing.T) {
	a := newRuleEditTestApp(t)
	a.snapshot = testNetworkSnapshot()
	if err := a.LoadRuleDraft(); err != nil {
		t.Fatal(err)
	}
	if _, err := a.assignAdapterBoard(nil, "192.0.2.42", a.snapshot.Adapters[0]); err != nil {
		t.Fatal(err)
	}
	id := a.routeRules[0].ID
	a.adapterBoard.Expanded = map[string]bool{"id:nic-1": true}
	tester := ui.NewTester(a.adapterRulesPage, 1180, 1000)
	source, ok := tester.Find("用户目标 " + id)
	if !ok {
		t.Fatal("source chip missing")
	}
	target, ok := tester.Find("网卡分组 id:nic-2")
	if !ok {
		t.Fatal("collapsed target missing")
	}
	tester.Press(source.X+source.W/2, source.Y+source.H/2)
	tester.Move(source.X+source.W/2+20, source.Y+source.H/2+20)
	tester.Move(target.X+20, target.Y+20)
	tester.Release(target.X+20, target.Y+20)
	if len(a.routeRules) != 1 || a.routeRules[0].TargetID != "nic-2" {
		t.Fatalf("chip drop failed: %+v (%s)", a.routeRules, a.ruleFormError)
	}
	if a.adapterBoard.Expanded["id:nic-2"] || a.status != "已更新 1 项草稿，预览后统一应用" {
		t.Fatalf("drop changed collapse state or feedback: %s", a.status)
	}
}

func TestAdapterBoardSortsOfflineLastAndHonorsHiddenGroups(t *testing.T) {
	a := newRuleEditTestApp(t)
	a.snapshot = testNetworkSnapshot()
	a.snapshot.Adapters = append(a.snapshot.Adapters,
		network.Adapter{ID: "offline-1", Name: "离线甲"},
		network.Adapter{ID: "offline-2", Name: "离线乙"})
	a.adapterBoard.ShowAll = true
	groups := a.boardGroups()
	if len(groups) < 3 || groups[len(groups)-1].Adapter.Up || groups[len(groups)-2].Adapter.Up {
		t.Fatalf("offline adapters not last: %+v", keysOfBoardGroups(groups))
	}
	a.adapterBoard.Sort = boardSortName
	names := []string{}
	for _, group := range a.boardGroups() {
		names = append(names, a.displayAdapterName(group.Adapter.Name))
	}
	onlineSeenOffline := false
	for _, group := range a.boardGroups() {
		if !group.Adapter.Up {
			onlineSeenOffline = true
			continue
		}
		if onlineSeenOffline {
			t.Fatalf("name sort moved an online adapter behind an offline one: %v", names)
		}
	}
	a.adapterBoard.Sort = boardSortOnline
	a.adapterBoard.Hidden = map[string]bool{"id:nic-1": true}
	for _, group := range a.boardGroups() {
		if group.Key == "id:nic-1" {
			t.Fatal("hidden group still rendered")
		}
	}
	if a.hiddenBoardGroupCount() != 1 {
		t.Fatalf("hidden count: %d", a.hiddenBoardGroupCount())
	}
	a.adapterBoard.HiddenTab = true
	found := false
	for _, group := range a.boardGroups() {
		if group.Key == "id:nic-1" {
			found = true
		}
	}
	if !found {
		t.Fatal("hidden tab did not list the hidden group")
	}
	a.adapterBoard.HiddenTab = false
}

func keysOfBoardGroups(groups []adapterBoardGroup) []string {
	out := make([]string, 0, len(groups))
	for _, group := range groups {
		out = append(out, group.Key)
	}
	return out
}

func TestAdapterBoardColumnsBalanceByEstimatedHeight(t *testing.T) {
	groups := []adapterBoardGroup{
		{Key: "id:tall", Routes: make([]network.Route, 12)},
		{Key: "id:short"},
		{Key: "id:short2"},
	}
	plan := planAdapterBoardColumns(groups, map[string]bool{"id:tall": true}, 2)
	if len(plan) != 2 || len(plan[0]) != 1 || plan[0][0].Key != "id:tall" {
		t.Fatalf("tall card not packed alone: %+v", plan)
	}
	if len(plan[1]) != 2 {
		t.Fatalf("short cards not stacked in the other column: %+v", plan)
	}
	if boardColumnCount(1600) != 3 || boardColumnCount(900) != 2 || boardColumnCount(700) != 1 {
		t.Fatal("column count does not follow available width")
	}
	for _, size := range [][3]int{{800, 1000, 1}, {1180, 860, 2}, {1440, 900, 3}, {1466, 900, 3}, {1600, 900, 3}} {
		a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
		a.snapshot = testNetworkSnapshot()
		a.snapshot.Adapters = append(a.snapshot.Adapters, network.Adapter{ID: "nic-3", Name: "Ethernet 3", Kind: "Ethernet", Up: true, Addresses: []string{"192.0.2.3/24"}})
		a.page = pageRules
		tester := ui.NewTester(a.view, size[0], size[1])
		columns := map[float32]bool{}
		for _, label := range []string{"网卡分组 id:nic-1", "网卡分组 id:nic-2", "网卡分组 id:nic-3"} {
			box, ok := tester.Find(label)
			if !ok {
				t.Fatalf("%dx%d: missing %s", size[0], size[1], label)
			}
			if box.X < 0 || box.X+box.W > float32(size[0])+1 || box.W < 240 {
				t.Fatalf("%dx%d: %s outside window or too narrow: %+v", size[0], size[1], label, box)
			}
			columns[box.X] = true
		}
		if len(columns) != size[2] {
			t.Fatalf("%dx%d: got %d rendered columns, want %d", size[0], size[1], len(columns), size[2])
		}
	}
}

func TestAdapterBoardPaginationClamps(t *testing.T) {
	for _, tc := range []struct{ count, page, start, end, pages int }{{0, 7, 0, 0, 1}, {25, 100, 24, 25, 3}, {25, -1, 0, 12, 3}} {
		s, e, p := boardPageBounds(tc.count, tc.page, 12)
		if s != tc.start || e != tc.end || p != tc.pages {
			t.Fatalf("%+v => %d %d %d", tc, s, e, p)
		}
	}
}

func TestAdapterBoardLayoutAndBoundedRouteRendering(t *testing.T) {
	for _, size := range [][2]int{{800, 560}, {1180, 860}, {1600, 900}} {
		a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
		a.snapshot = testNetworkSnapshot()
		a.page = pageRules
		for i := 0; i < 1000; i++ {
			a.snapshot.Routes = append(a.snapshot.Routes, network.Route{InterfaceID: "nic-1", InterfaceName: "Ethernet", Prefix: fmt.Sprintf("10.%d.%d.0/24", i/256, i%256)})
		}
		a.routeRules = []RouteRule{{ID: "long", Match: strings.Repeat("long-domain.", 18) + "example.com", TargetID: "nic-1", TargetName: "Ethernet", Enabled: true}}
		a.adapterBoard.Expanded = map[string]bool{"id:nic-1": true, "id:nic-2": true}
		tester := ui.NewTester(a.view, size[0], size[1])
		assertRuleBoxesInside(t, tester, size[0], []string{"网卡看板", "规则列表"})
		assertRuleBoxesInside(t, tester, size[0], []string{"网卡分组 id:nic-1", "网卡分组 id:nic-2"})
		texts := strings.Join(tester.Texts(), "\n")
		if !strings.Contains(texts, "在线") || !strings.Contains(texts, "只读") {
			t.Fatalf("missing card content at %v", size)
		}
		if n := strings.Count(texts, "· 只读"); n > 12 {
			t.Fatalf("unbounded route rendering: %d", n)
		}
		if err := tester.Click("规则列表"); err != nil {
			t.Fatal(err)
		}
		if !a.adapterBoard.List {
			t.Fatal("list switch failed")
		}
	}
}

func TestAdapterBoardKeepsHiddenAdaptersReachableWhenIrrelevant(t *testing.T) {
	a := newRuleEditTestApp(t)
	a.snapshot = testNetworkSnapshot()
	a.snapshot.Adapters = append(a.snapshot.Adapters, network.Adapter{ID: "stale", Name: "旧网卡", Kind: "Ethernet"})
	// Simulate an adapter hidden while it was still online. It is now offline
	// without rules or routes, so relevance trimming would otherwise drop it.
	a.adapterBoard.Hidden = map[string]bool{"id:stale": true}
	a.adapterBoard.HiddenTab = true
	tester := ui.NewTester(a.adapterRulesPage, 1180, 860)
	if _, ok := tester.Find("网卡分组 id:stale"); !ok {
		t.Fatal("hidden adapter disappeared once it became irrelevant")
	}
	if !tester.HasText("隐藏 1") {
		t.Fatalf("hidden count lost the offline adapter: %v", tester.Texts())
	}
	if err := tester.Click("显示此网卡；重新放回未隐藏分组"); err != nil {
		t.Fatal(err)
	}
	tester.Frame()
	if a.adapterBoard.Hidden["id:stale"] {
		t.Fatal("restore click did not unhide the adapter")
	}
}

func TestAdapterBoardHideControlsUseEyeIconsNotText(t *testing.T) {
	a := newRuleEditTestApp(t)
	a.snapshot = testNetworkSnapshot()
	tester := ui.NewTester(a.adapterRulesPage, 1180, 860)
	for _, text := range tester.Texts() {
		if strings.Contains(text, "▣") {
			t.Fatalf("text glyph still used as an icon: %q", text)
		}
		if text == "隐藏" || text == "显示" {
			t.Fatalf("hide control still rendered as text: %q", text)
		}
	}
	if _, ok := tester.Find("隐藏此网卡；可从顶部“隐藏”分组恢复"); !ok {
		t.Fatal("card hide control lacks its accessible eye icon label")
	}
	if err := tester.Click("隐藏此网卡；可从顶部“隐藏”分组恢复"); err != nil {
		t.Fatal(err)
	}
	tester.Frame()
	if !a.adapterBoard.Hidden["id:nic-1"] {
		t.Fatal("eye icon did not hide the card")
	}
	if _, ok := tester.Find("网卡分组 id:nic-1"); ok {
		t.Fatal("hidden card still rendered in the visible tab")
	}
	if err := tester.Click("查看已隐藏的网卡；眼睛图标表示当前不可见"); err != nil {
		t.Fatal(err)
	}
	tester.Frame()
	if _, ok := tester.Find("显示此网卡；重新放回未隐藏分组"); !ok {
		t.Fatal("hidden tab lacks the eye-off restore control")
	}
}

func TestAdapterBoardCardTargetValidation(t *testing.T) {
	for _, target := range []string{"example.org", "10.20.30.40", "10.44.0.0/16", "example.org:443"} {
		if err := validateAdapterBoardCardTarget(target); err != nil {
			t.Fatalf("rejected %q: %v", target, err)
		}
	}
	for _, target := range []string{"", "2001:db8::1", "2001:db8::/32"} {
		if err := validateAdapterBoardCardTarget(target); err == nil {
			t.Fatalf("accepted %q", target)
		}
	}
	if err := validateAdapterBoardCardTarget("2001:db8::1"); !strings.Contains(err.Error(), "IPv6") {
		t.Fatalf("IPv6 error is not explicit: %v", err)
	}
}

func TestAdapterBoardCardAddsTargetsWithoutTopInput(t *testing.T) {
	for _, tc := range []struct{ name, input, want string }{
		{"domain", "card.example.org", "card.example.org"},
		{"ipv4", "10.20.30.40", "10.20.30.40/32"},
		{"cidr", "10.44.0.0/16", "10.44.0.0/16"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newRuleEditTestApp(t)
			a.snapshot = testNetworkSnapshot()
			if err := a.LoadRuleDraft(); err != nil {
				t.Fatal(err)
			}
			// The toolbar input stays empty: the card form must stand alone.
			a.adapterBoard.NewTarget = ""
			tester := ui.NewTester(a.adapterRulesPage, 1180, 860)
			open := "直接添加目标到此网卡"
			if tc.name == "domain" {
				// The old button was disabled while the toolbar input was empty.
				if err := tester.Click("展开或收起这张网卡的分组；收起后仍可接收拖入的目标"); err != nil {
					t.Fatal(err)
				}
				open = "添加目标到此网卡"
			}
			if err := tester.Click(open); err != nil {
				t.Fatal(err)
			}
			if _, ok := tester.Find("卡片目标"); !ok {
				t.Fatal("card form did not open")
			}
			// Opening the card focuses its input, so typing and Enter work immediately.
			tester.Type(tc.input)
			tester.Key(0, ui.KeyEnter)
			if len(a.routeRules) != 1 {
				t.Fatalf("card form added %d rules: %+v (%s)", len(a.routeRules), a.routeRules, a.ruleFormError)
			}
			rule := a.routeRules[0]
			if rule.Match != tc.want || rule.TargetID != "nic-1" || rule.TargetName != "Ethernet" {
				t.Fatalf("wrong binding: %+v", rule)
			}
			if a.adapterBoard.AddOpen["id:nic-1"] {
				t.Fatal("card form stayed open after Enter")
			}
			if a.status != "已更新 1 项草稿，预览后统一应用" {
				t.Fatalf("card feedback differs from drop feedback: %s", a.status)
			}
		})
	}
}

func TestAdapterBoardCardFormKeepsInputOnErrorAndCanCancel(t *testing.T) {
	a := newRuleEditTestApp(t)
	a.snapshot = testNetworkSnapshot()
	if err := a.LoadRuleDraft(); err != nil {
		t.Fatal(err)
	}
	tester := ui.NewTester(a.adapterRulesPage, 1180, 860)
	if err := tester.Click("直接添加目标到此网卡"); err != nil {
		t.Fatal(err)
	}
	if err := tester.Click("卡片目标"); err != nil {
		t.Fatal(err)
	}
	tester.Type("2001:db8::1")
	tester.Key(0, ui.KeyEnter)
	if len(a.routeRules) != 0 {
		t.Fatalf("invalid target was added: %+v", a.routeRules)
	}
	if !tester.HasText("暂不支持 IPv6 目标，请使用域名、IPv4 或 IPv4 CIDR") {
		t.Fatalf("inline error missing: %v", tester.Texts())
	}
	if !a.adapterBoard.AddOpen["id:nic-1"] {
		t.Fatal("form closed after a validation error")
	}
	target := a.adapterBoard.AddTarget["id:nic-1"]
	if target == nil || *target != "2001:db8::1" {
		t.Fatalf("input was not retained: %v", target)
	}
	if err := tester.Click("取消添加"); err != nil {
		t.Fatal(err)
	}
	if a.adapterBoard.AddOpen["id:nic-1"] || a.adapterBoard.AddTarget["id:nic-1"] != nil {
		t.Fatal("cancel did not clear the card form")
	}
	if len(a.routeRules) != 0 {
		t.Fatalf("cancel added a rule: %+v", a.routeRules)
	}
}

func TestAdapterBoardCardFormWorksInSmallWindow(t *testing.T) {
	a := newRuleEditTestApp(t)
	a.snapshot = testNetworkSnapshot()
	if err := a.LoadRuleDraft(); err != nil {
		t.Fatal(err)
	}
	tester := ui.NewTester(a.adapterRulesPage, 800, 560)
	if err := tester.Click("展开或收起这张网卡的分组；收起后仍可接收拖入的目标"); err != nil {
		t.Fatal(err)
	}
	if err := tester.Click("直接添加目标到此网卡"); err != nil {
		t.Fatal(err)
	}
	box, ok := tester.Find("卡片目标")
	if !ok || box.X < 0 || box.X+box.W > 800 {
		t.Fatalf("card form input outside window: %+v", box)
	}
	if err := tester.Click("卡片目标"); err != nil {
		t.Fatal(err)
	}
	tester.Type("small.example")
	tester.Key(0, ui.KeyEnter)
	if len(a.routeRules) != 1 || a.routeRules[0].Match != "small.example" || a.routeRules[0].TargetID != "nic-1" {
		t.Fatalf("small-window add failed: %+v (%s)", a.routeRules, a.ruleFormError)
	}
}

func TestAdapterBoardGroupsSystemRoutesUnderOneReadOnlyHeading(t *testing.T) {
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	a.snapshot = testNetworkSnapshot()
	for i := 0; i < 30; i++ {
		a.snapshot.Routes = append(a.snapshot.Routes, network.Route{
			InterfaceID: "nic-1", InterfaceName: "Ethernet",
			Prefix: fmt.Sprintf("10.0.%d.0/24", i), NextHop: "192.168.20.1", Metric: 25,
		})
	}
	a.adapterBoard.Expanded = map[string]bool{"id:nic-1": true}
	tester := ui.NewTester(a.adapterRulesPage, 1180, 1400)
	texts := tester.Texts()
	readOnly := 0
	for _, text := range texts {
		if text == "只读" {
			readOnly++
		}
		if text == "10.0.0.0/24 · 只读" {
			t.Fatal("route row still repeats the read-only label")
		}
	}
	if readOnly != 1 {
		t.Fatalf("read-only label count = %d: %v", readOnly, texts)
	}
	if !tester.HasText("系统 / VPN 路由 30") {
		t.Fatalf("grouped route heading missing: %v", texts)
	}
	if tester.HasText("10.0.0.0/24") {
		t.Fatal("collapsed route rows should stay hidden")
	}
	if err := tester.Click("展开或收起系统 / VPN 路由"); err != nil {
		t.Fatal(err)
	}
	tester.Frame()
	if !tester.HasText("10.0.0.0/24") || !tester.HasText("系统路由 1 / 3 页") {
		t.Fatalf("first route page missing: %v", tester.Texts())
	}
	if err := tester.Click("系统路由下一页"); err != nil {
		t.Fatal(err)
	}
	tester.Frame()
	if !tester.HasText("10.0.12.0/24") || !tester.HasText("系统路由 2 / 3 页") {
		t.Fatalf("route paging failed: %v", tester.Texts())
	}
}

func TestAdapterBoardCardUsesCurrentSnapshotAdapter(t *testing.T) {
	a := newRuleEditTestApp(t)
	a.snapshot = testNetworkSnapshot()
	groups := a.boardGroups()
	var card adapterBoardGroup
	for _, group := range groups {
		if group.Adapter.ID == "nic-1" {
			card = group
		}
	}
	a.snapshot.Adapters[0].Name = "Ethernet 2"
	adapter, ok := a.adapterBoardCardAdapter(card)
	if !ok || adapter.Name != "Ethernet 2" || adapter.ID != "nic-1" {
		t.Fatalf("stale card adapter reused: %+v ok=%v", adapter, ok)
	}
	a.snapshot.Adapters[0].ID = "nic-1-replaced"
	if _, ok := a.adapterBoardCardAdapter(card); ok {
		t.Fatal("replacement adapter with a new ID inherited the stale binding")
	}
}
