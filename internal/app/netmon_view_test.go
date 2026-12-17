package app

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
	"net-router/internal/gateway"
	"net-router/internal/netmon"
	"net-router/internal/network"
)

func TestNetMonitorPageLiveAndHistoryViewsAcrossWindowSizes(t *testing.T) {
	a := acceptanceLayoutApp(t)
	mon := a.ensureNetMonitor()
	now := time.Now()
	mon.ObserveProcess(9001, "demo-client.exe", `C:\Apps\demo-client.exe`, now)
	mon.ObserveDNS(9001, "api.example.invalid", []netip.Addr{netip.MustParseAddr("203.0.113.10")}, netmon.SourceDNSETW, now)
	mon.ObserveConnection(9001, "TCP", netip.MustParseAddr("192.0.2.2"), 52001, netip.MustParseAddr("203.0.113.10"), 443, now)
	mon.ObserveTraffic("TCP", netip.MustParseAddr("192.0.2.2"), 52001, netip.MustParseAddr("203.0.113.10"), 443, 8*1024, 64*1024, now)
	mon.ObservePacketHost("TCP", netip.MustParseAddr("192.0.2.2"), 52001, netip.MustParseAddr("203.0.113.10"), 443, "api.example.invalid", netmon.SourceSNI, now)
	if err := mon.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	histSnap, err := mon.HistorySnapshot(7, netmon.Filter{})
	if err != nil {
		t.Fatalf("HistorySnapshot: %v", err)
	}
	a.netMonUI.HistorySnap = histSnap
	a.netMonUI.HistoryLoaded = true
	a.netMonUI.HistoryLoadedAt = time.Now()
	a.netMonUI.LastHistoryKey = "7|||false"

	modes := []struct {
		name      string
		tab       int
		view      int
		colHeader string
	}{
		{"live-program", netMonTabLive, netMonViewByProgram, "路由 / 网速"},
		{"live-detail", netMonTabLive, netMonViewDetails, "路由 / 网速"},
		{"history-program", netMonTabHistory, netMonViewByProgram, "路由 / 流量"},
		{"history-detail", netMonTabHistory, netMonViewDetails, "路由 / 流量"},
	}

	for _, mode := range modes {
		for _, size := range acceptanceLayoutSizes {
			a.page = pageMonitor
			a.netMonUI.Tab = mode.tab
			a.netMonUI.ViewMode = mode.view
			tester := ui.NewTester(a.view, size.Width, size.Height)
			texts := strings.Join(tester.Texts(), "\n")
			if mon.Supported() {
				if !strings.Contains(texts, "demo-client.exe") || !strings.Contains(texts, "api.example.invalid") {
					t.Fatalf("%s (%s) missing expected monitor record; got:\n%s", mode.name, size.Name, texts)
				}
				if !strings.Contains(texts, mode.colHeader) {
					t.Fatalf("%s (%s) missing column header %q; got:\n%s", mode.name, size.Name, mode.colHeader, texts)
				}
				if mode.tab == netMonTabLive && !strings.Contains(texts, "KB/s") {
					t.Fatalf("%s (%s) missing formatted live speed; got:\n%s", mode.name, size.Name, texts)
				}
				if mode.tab == netMonTabHistory && !strings.Contains(texts, "72.0 KB") {
					t.Fatalf("%s (%s) missing formatted history traffic; got:\n%s", mode.name, size.Name, texts)
				}
			} else if !strings.Contains(texts, "当前系统不支持本地程序网络请求监控") {
				t.Fatalf("%s (%s) missing unsupported platform hint; got:\n%s", mode.name, size.Name, texts)
			}
			nodes := readLayoutNodes(t, tester)
			assertNoHorizontalOverflow(t, nodes, size.Width)
			assertIconButtonsNamed(t, nodes)
		}
	}
}

func TestNetMonRouteContextResolution(t *testing.T) {
	snap := network.Snapshot{
		Adapters: []network.Adapter{
			{ID: "eth0", Name: "Eth0", Index: 10, Up: true, Kind: "Ethernet", Addresses: []string{"192.0.2.10/24"}, Metric: 15},
			{ID: "wifi0", Name: "WLAN0", Index: 11, Up: true, Kind: "Wi-Fi", Addresses: []string{"198.51.100.10/24"}, Metric: 25},
			{ID: "vpn0", Name: "CorpVPN", Index: 12, Up: true, Kind: "Tunnel", Tunnel: true, Addresses: []string{"10.8.0.2/24"}, Metric: 20},
			{ID: "gw0", Name: gateway.DefaultAdapterName, Index: 99, LUID: 9999, Up: true, Kind: "Tunnel", Tunnel: true, Addresses: []string{"198.19.254.1/30"}, Metric: 5},
		},
		Routes: []network.Route{
			{InterfaceID: "eth0", InterfaceName: "Eth0", Prefix: "0.0.0.0/0", NextHop: "192.0.2.1", Metric: 10},
			{InterfaceID: "vpn0", InterfaceName: "CorpVPN", Prefix: "10.80.0.0/16", NextHop: "10.8.0.1", Metric: 5},
			{InterfaceID: "gw0", InterfaceName: gateway.DefaultAdapterName, Prefix: "0.0.0.0/1", Metric: 1},
			{InterfaceID: "gw0", InterfaceName: gateway.DefaultAdapterName, Prefix: "128.0.0.0/1", Metric: 1},
		},
	}

	gwPolicy := &gateway.PolicySnapshot{
		Mode:              "split",
		DirectNIC:         gateway.AdapterBinding{ID: "eth0", Name: "Eth0", Index: 10, LocalIP: netip.MustParseAddr("192.0.2.10")},
		ProxyUplinkNIC:    gateway.AdapterBinding{ID: "wifi0", Name: "WLAN0", Index: 11, LocalIP: netip.MustParseAddr("198.51.100.10")},
		UpstreamProxyAddr: "127.0.0.1:7890",
		DomainRules: []gateway.DomainRule{
			{Target: "direct.example.invalid", Kind: "domain", Mode: "direct"},
		},
		RouteRules: []gateway.RouteRule{
			{
				Match:         "vpn.example.invalid",
				Kind:          "domain",
				TargetAdapter: gateway.AdapterBinding{ID: "vpn0", Name: "CorpVPN", Index: 12, LocalIP: netip.MustParseAddr("10.8.0.2"), IsTunnel: true},
			},
			{
				Match:         "blocked.example.invalid",
				Kind:          "domain",
				OfflineReject: true,
			},
		},
	}
	gwPolicy.Prepare()

	ctx := buildNetMonRouteContext(1, "", snap, AppSettings{}, DesktopScheme{WiredID: "eth0", WiredName: "Eth0", WifiID: "wifi0", WifiName: "WLAN0", Mode: "split"}, "split", true, gwPolicy, 9999, nil, nil)

	// 1. Gateway proxy default
	rProxy := ctx.resolve(netmon.RouteQuery{
		Protocol: "TCP",
		SrcIP:    netip.MustParseAddr("198.19.254.1"),
		DstIP:    netip.MustParseAddr("203.0.113.50"),
		DstPort:  443,
		Domain:   "api.example.invalid",
	})
	if rProxy.Path != "代理 → WLAN0" || rProxy.Kind != "proxy" || !strings.Contains(rProxy.Detail, "127.0.0.1:7890") {
		t.Fatalf("unexpected proxy route: %+v", rProxy)
	}

	// 2. Gateway direct domain rule
	rDirect := ctx.resolve(netmon.RouteQuery{
		Protocol: "TCP",
		SrcIP:    netip.MustParseAddr("198.19.254.1"),
		DstIP:    netip.MustParseAddr("203.0.113.51"),
		DstPort:  443,
		Domain:   "direct.example.invalid",
	})
	if rDirect.Path != "直连 → Eth0" || rDirect.Kind != "direct" {
		t.Fatalf("unexpected direct route: %+v", rDirect)
	}

	// 3. Gateway VPN route rule
	rVPN := ctx.resolve(netmon.RouteQuery{
		Protocol: "TCP",
		SrcIP:    netip.MustParseAddr("198.19.254.1"),
		DstIP:    netip.MustParseAddr("203.0.113.52"),
		DstPort:  443,
		Domain:   "vpn.example.invalid",
	})
	if rVPN.Path != "隧道 → CorpVPN" || rVPN.Kind != "vpn" {
		t.Fatalf("unexpected VPN route: %+v", rVPN)
	}

	// 4. Gateway offline-reject rule
	rReject := ctx.resolve(netmon.RouteQuery{
		Protocol: "TCP",
		SrcIP:    netip.MustParseAddr("198.19.254.1"),
		DstIP:    netip.MustParseAddr("203.0.113.53"),
		DstPort:  443,
		Domain:   "blocked.example.invalid",
	})
	if rReject.Path != "已拦截" || rReject.Kind != "reject" {
		t.Fatalf("unexpected reject route: %+v", rReject)
	}

	// 5. Direct socket bound to VPN adapter IP (bypassed WinTUN)
	rBypassVPN := ctx.resolve(netmon.RouteQuery{
		Protocol: "TCP",
		SrcIP:    netip.MustParseAddr("10.8.0.2"),
		DstIP:    netip.MustParseAddr("10.80.1.9"),
		DstPort:  443,
	})
	if rBypassVPN.Path != "隧道 → CorpVPN" || rBypassVPN.Kind != "vpn" {
		t.Fatalf("unexpected bypass VPN route: %+v", rBypassVPN)
	}

	// 6. Gateway OFF fallback to OS routing table
	ctxOff := buildNetMonRouteContext(1, "", snap, AppSettings{}, DesktopScheme{}, "wired", false, nil, 0, nil, nil)
	rOS := ctxOff.resolve(netmon.RouteQuery{
		Protocol: "TCP",
		DstIP:    netip.MustParseAddr("10.80.2.3"),
		DstPort:  443,
	})
	if rOS.Path != "隧道 → CorpVPN" || rOS.Kind != "vpn" {
		t.Fatalf("unexpected OS route fallback: %+v", rOS)
	}

	// 7. User-configured custom adapter labels override raw OS adapter names
	ctxLabeled := buildNetMonRouteContext(
		1, "", snap, AppSettings{},
		DesktopScheme{WiredID: "eth0", WiredName: "Eth0", WifiID: "wifi0", WifiName: "WLAN0", Mode: "split"},
		"split", true, gwPolicy, 9999,
		map[string]string{"eth0": "办公专线", "wifi0": "无线出口"},
		map[string]string{"eth0": "办公专线", "wlan0": "无线出口"},
	)
	rLabeledDirect := ctxLabeled.resolve(netmon.RouteQuery{
		Protocol: "TCP",
		SrcIP:    netip.MustParseAddr("198.19.254.1"),
		DstIP:    netip.MustParseAddr("203.0.113.51"),
		DstPort:  443,
		Domain:   "direct.example.invalid",
	})
	if rLabeledDirect.Path != "直连 → 办公专线" {
		t.Fatalf("expected custom direct adapter label, got %+v", rLabeledDirect)
	}
	rLabeledProxy := ctxLabeled.resolve(netmon.RouteQuery{
		Protocol: "TCP",
		SrcIP:    netip.MustParseAddr("198.19.254.1"),
		DstIP:    netip.MustParseAddr("203.0.113.50"),
		DstPort:  443,
		Domain:   "api.example.invalid",
	})
	if rLabeledProxy.Path != "代理 → 无线出口" {
		t.Fatalf("expected custom proxy uplink label, got %+v", rLabeledProxy)
	}
}
