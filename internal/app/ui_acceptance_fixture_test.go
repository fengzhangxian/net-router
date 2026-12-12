package app

import (
	"fmt"
	"reflect"
	"testing"
	"unsafe"

	"github.com/egoist/mygo/ui"
	"net-router/internal/network"
)

// Layout acceptance fixtures. They only read the geometry and accessibility
// information that MyGo's Tester produces; no product code is touched.
//
// The test data uses documentation addresses only (RFC 5737) and
// example.invalid, so nothing here depends on a real network.

var acceptanceLayoutSizes = []struct {
	Name   string
	Width  int
	Height int
}{
	{"800x560", 800, 560},
	{"1180x800", 1180, 800},
	{"1440x900", 1440, 900},
}

type acceptancePageCase struct {
	Page     int
	Title    string
	Subtitle string
	// PrimaryTexts are visible button texts; PrimaryLabels are accessible
	// names of icon buttons. At least one of them must be rendered and
	// reachable by scrolling.
	PrimaryTexts  []string
	PrimaryLabels []string
	MinCards      int
}

func acceptancePages() []acceptancePageCase {
	pages := make([]acceptancePageCase, len(pageTitles))
	for i, title := range pageTitles {
		pages[i] = acceptancePageCase{Page: i, Title: title, Subtitle: pageSubtitle(i), MinCards: 1}
	}
	pages[pageOverview].PrimaryTexts = []string{"智能分流"}
	pages[pageDualNetwork].PrimaryTexts = []string{"生成并应用"}
	pages[pagePrograms].PrimaryLabels = []string{"添加或编辑规则", "收起编辑表单"}
	pages[pageDomainRouting].PrimaryLabels = []string{"添加或编辑规则", "收起编辑表单"}
	pages[pageRules].PrimaryLabels = []string{"预览变更"}
	pages[pageDiagnostics].PrimaryLabels = []string{"刷新拓扑", "查询实际线路"}
	pages[pageNetworkDiagnostics].PrimaryTexts = []string{"运行诊断"}
	pages[pageDNS].PrimaryTexts = []string{"保存并应用 DNS"}
	pages[pageSettings].PrimaryTexts = []string{"保存设置"}
	pages[pageAbout].PrimaryTexts = []string{"检查更新"}
	pages[pageOverview].MinCards = 3
	pages[pageDualNetwork].MinCards = 3
	pages[pageNetworkDiagnostics].MinCards = 4
	pages[pageDNS].MinCards = 3
	pages[pageSettings].MinCards = 3
	pages[pageAbout].MinCards = 3
	return pages
}

// acceptanceLayoutApp builds the smallest App that renders every page with
// representative content. It mirrors the fixtures used by the existing
// acceptance tests, but with RFC 5737 addresses.
func acceptanceLayoutApp(t *testing.T) *App {
	t.Helper()
	root := t.TempDir()
	settings := AppSettings{
		Version: 1, WiredDisplayName: "公司线路", WifiDisplayName: "无线线路",
		ControllerURL: "http://127.0.0.1:9090", DefaultProxyGroup: "默认代理组",
		AutoFallback: true, AutoUpdateSubscription: true, ForceReloadUnchanged: true,
		ProtectProxyEgress: true, SubscriptionIntervalMinutes: 30,
		DNS: &DNSSettings{
			Enabled: true, DirectAuto: true, NodeAuto: true,
			DirectServers: "192.0.2.53", NodeServers: "198.51.100.53",
		},
	}
	if err := (AppSettingsStore{Root: root}).Save(settings); err != nil {
		t.Fatalf("save settings: %v", err)
	}
	policy := NetworkPolicy{
		Programs: []ProgramRule{
			{ID: "p1", Process: "example-app.exe", Mode: "direct", Enabled: true},
		},
		DomainRules: []DomainRule{
			{ID: "d1", Target: "api.example.invalid", Kind: "domain", Mode: "direct", Enabled: true},
		},
	}
	if err := (RoutingPolicyStore{Root: root}).Save(policy); err != nil {
		t.Fatalf("save policy: %v", err)
	}
	if _, err := (RouteRuleStore{Root: root}).Upsert(RouteRule{
		Match: "203.0.113.0/24", Kind: "cidr", TargetID: "wired", TargetName: "Ethernet",
		DNS: "192.0.2.53", Enabled: true,
	}); err != nil {
		t.Fatalf("save route rule: %v", err)
	}
	snap := network.Snapshot{Elevated: true, Adapters: []network.Adapter{
		{ID: "wired", Name: "Ethernet", Kind: "Ethernet", Up: true, Metric: 25, Automatic: true, Addresses: []string{"192.0.2.2/24"}},
		{ID: "wifi", Name: "WLAN", Kind: "Wi-Fi", Up: true, Metric: 10, Addresses: []string{"198.51.100.2/24"}},
		{ID: "vpn", Name: "OpenVPN", Kind: "Virtual", Up: true, Metric: 1, Addresses: []string{"203.0.113.5/24"}},
	}, Routes: []network.Route{
		{InterfaceID: "wired", InterfaceName: "Ethernet", Prefix: "0.0.0.0/0", NextHop: "192.0.2.1", Metric: 0},
		{InterfaceID: "wifi", InterfaceName: "WLAN", Prefix: "0.0.0.0/0", NextHop: "198.51.100.1", Metric: 0},
		{InterfaceID: "wired", InterfaceName: "Ethernet", Prefix: "192.0.2.0/24", NextHop: "0.0.0.0", Metric: 256},
		{InterfaceID: "vpn", InterfaceName: "OpenVPN", Prefix: "203.0.113.0/24", NextHop: "203.0.113.1", Metric: 1},
	}}
	a := newApp(Engine{Net: &fakeNetwork{State: snap}, Store: Store{Root: root}})
	a.snapshot = snap
	a.wired = "Ethernet"
	a.wifi = "WLAN"
	a.routeNIC = a.wired
	a.scheme = &DesktopScheme{
		ID: "default", Name: "智能分流", Mode: "split", Enabled: true,
		WiredID: "wired", WiredName: "Ethernet", WifiID: "wifi", WifiName: "WLAN",
		CompanyDNS: "192.0.2.1", FailoverToWired: true, StartOnLogin: true,
	}
	a.companyDNS = "192.0.2.1"
	loadedSettings, err := (AppSettingsStore{Root: root}).Load()
	if err != nil {
		t.Fatalf("load settings: %v", err)
	}
	a.applyAppSettings(loadedSettings)
	loadedPolicy, err := (RoutingPolicyStore{Root: root}).Load()
	if err != nil {
		t.Fatalf("load policy: %v", err)
	}
	a.programs = loadedPolicy.Programs
	a.domainRules = loadedPolicy.DomainRules
	rules, err := (RouteRuleStore{Root: root}).Load()
	if err != nil {
		t.Fatalf("load route rules: %v", err)
	}
	a.routeRules = bindBuiltInRules(rules, a.snapshot, *a.scheme)
	a.proxyGroups = []string{"默认代理组"}
	a.programMode = "direct"
	a.programProxyGroup = "默认代理组"
	a.domainMode = "direct"
	a.domainProxyGroup = "默认代理组"
	a.topologyRows = []TopologyRow{{
		Process: "example-app.exe", Destination: "api.example.invalid",
		Network: "tcp", Route: "DIRECT", Rule: "IP-CIDR",
	}}
	a.lastSync = "2026-11-08T20:30:54+08:00"
	a.lastRefresh = "20:30:54"
	a.status = "网络状态已刷新"
	return a
}

// layoutNode is the subset of MyGo's internal node state that the layout
// acceptance checks need. MyGo v0.7.4 does not expose element geometry other
// than Tester.Find, which only matches text, so this test reads the fields
// through reflection. The product code is unaffected.
type layoutNode struct {
	Parent      int
	Text        string
	Label       string
	Description string
	X, Y, W, H  float32
	Radius      float32
	BorderAlpha uint8
	Flags       uint32
	Kind        uint8
	Hidden      bool
	ContentH    float64
}

const (
	layoutFlagClickable = 1 << 0
	layoutFlagScrollX   = 1 << 4
	layoutFlagScrollY   = 1 << 5
	layoutKindIcon      = 4
	layoutCardRadius    = 14
)

func layoutField(v reflect.Value) reflect.Value {
	if v.CanInterface() {
		return v
	}
	return reflect.NewAt(v.Type(), unsafe.Pointer(v.UnsafeAddr())).Elem()
}

// readLayoutNodes walks the laid-out tree from MyGo's tester.
func readLayoutNodes(t *testing.T, tester *ui.Tester) []layoutNode {
	t.Helper()
	rt := layoutField(reflect.ValueOf(tester).Elem().FieldByName("rt"))
	engine := layoutField(rt).Elem()
	ctx := layoutField(engine.FieldByName("c"))
	root := layoutField(ctx.FieldByName("root"))

	var nodes []layoutNode
	var walk func(v reflect.Value, parent int)
	walk = func(v reflect.Value, parent int) {
		if !v.IsValid() || v.IsNil() {
			return
		}
		el := v.Elem()
		radius := layoutField(el.FieldByName("radius"))
		border := layoutField(el.FieldByName("borderC"))
		node := layoutNode{
			Parent:      parent,
			Text:        layoutField(el.FieldByName("text")).String(),
			Label:       layoutField(el.FieldByName("label")).String(),
			Description: layoutField(el.FieldByName("description")).String(),
			X:           float32(layoutField(el.FieldByName("x")).Float()),
			Y:           float32(layoutField(el.FieldByName("y")).Float()),
			W:           float32(layoutField(el.FieldByName("w")).Float()),
			H:           float32(layoutField(el.FieldByName("h")).Float()),
			Radius:      float32(radius.Index(0).Float()),
			BorderAlpha: uint8(layoutField(border.FieldByName("A")).Uint()),
			Flags:       uint32(layoutField(el.FieldByName("flags")).Uint()),
			Kind:        uint8(layoutField(el.FieldByName("kind")).Uint()),
			Hidden:      layoutField(el.FieldByName("hidden")).Bool(),
			ContentH:    layoutField(el.FieldByName("contentH")).Float(),
		}
		index := len(nodes)
		nodes = append(nodes, node)
		child := layoutField(el.FieldByName("first"))
		for !child.IsNil() {
			walk(child, index)
			child = layoutField(child.Elem().FieldByName("next"))
		}
	}
	walk(root, -1)
	return nodes
}

func (n layoutNode) right() float32  { return n.X + n.W }
func (n layoutNode) bottom() float32 { return n.Y + n.H }

func (n layoutNode) visible() bool {
	return !n.Hidden && n.W > 0 && n.H > 0
}

func layoutContainsIcon(nodes []layoutNode, index int) bool {
	if nodes[index].Kind == layoutKindIcon {
		return true
	}
	for i := range nodes {
		if i == index || nodes[i].Parent != index {
			continue
		}
		if layoutContainsIcon(nodes, i) {
			return true
		}
	}
	return false
}

func layoutAncestors(nodes []layoutNode, index int) []int {
	var out []int
	for p := nodes[index].Parent; p >= 0; p = nodes[p].Parent {
		out = append(out, p)
	}
	return out
}

func layoutDescendants(nodes []layoutNode, index int) []int {
	var out []int
	var collect func(int)
	collect = func(parent int) {
		for i := range nodes {
			if nodes[i].Parent == parent {
				out = append(out, i)
				collect(i)
			}
		}
	}
	collect(index)
	return out
}

// layoutCards returns top-level card panels (radius 14 with a visible border).
func layoutCards(nodes []layoutNode) []layoutNode {
	var out []layoutNode
	for i := range nodes {
		n := nodes[i]
		if !n.visible() || n.Radius < layoutCardRadius-0.1 || n.Radius > layoutCardRadius+0.1 || n.BorderAlpha == 0 {
			continue
		}
		nested := false
		for _, p := range layoutAncestors(nodes, i) {
			a := nodes[p]
			if a.Radius >= layoutCardRadius-0.1 && a.Radius <= layoutCardRadius+0.1 && a.BorderAlpha > 0 {
				nested = true
				break
			}
		}
		if !nested {
			out = append(out, n)
		}
	}
	return out
}

func layoutOverlap(a, b layoutNode, tolerance float32) bool {
	return a.X < b.right()-tolerance && b.X < a.right()-tolerance &&
		a.Y < b.bottom()-tolerance && b.Y < a.bottom()-tolerance
}

func layoutFindNode(nodes []layoutNode, match func(layoutNode) bool) (int, bool) {
	for i, n := range nodes {
		if n.visible() && match(n) {
			return i, true
		}
	}
	return -1, false
}

// layoutEnsureReachable verifies that a node is inside the window, scrolling
// its nearest scroll container when the content sits below the fold.
func layoutEnsureReachable(t *testing.T, tester *ui.Tester, width, height int, what string, match func(layoutNode) bool) {
	t.Helper()
	for attempt := 0; attempt < 4; attempt++ {
		nodes := readLayoutNodes(t, tester)
		index, ok := layoutFindNode(nodes, match)
		if !ok {
			t.Fatalf("%s not rendered", what)
		}
		n := nodes[index]
		if n.X >= -1 && n.right() <= float32(width)+1 && n.Y >= -1 && n.bottom() <= float32(height)+1 {
			return
		}
		scroller := -1
		for _, p := range layoutAncestors(nodes, index) {
			if nodes[p].Flags&(layoutFlagScrollX|layoutFlagScrollY) != 0 && nodes[p].visible() {
				scroller = p
				break
			}
		}
		if scroller < 0 {
			t.Fatalf("%s is outside the window at %s and has no scroll container: rect %.1f,%.1f %.1fx%.1f",
				what, fmt.Sprintf("%dx%d", width, height), n.X, n.Y, n.W, n.H)
		}
		s := nodes[scroller]
		delta := n.bottom() - float32(height) + 16
		if n.Y < 0 {
			delta = n.Y - 16
		}
		tester.Scroll(s.X+s.W/2, s.Y+s.H/2, 0, delta)
		tester.Frame()
	}
	t.Fatalf("%s remained unreachable after scrolling at %dx%d", what, width, height)
}

func layoutSidebarWidth(width int) float32 {
	if width < 1080 {
		return 190
	}
	return 238
}

func layoutPagePadding(width int) float32 {
	if width < 1080 {
		return 14
	}
	return 26
}
