package app

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
	"net-router/internal/netmon"
)

func TestNetMonitorPageLiveAndHistoryViewsAcrossWindowSizes(t *testing.T) {
	a := acceptanceLayoutApp(t)
	mon := a.ensureNetMonitor()
	now := time.Now()
	mon.ObserveProcess(9001, "demo-client.exe", `C:\Apps\demo-client.exe`, now)
	mon.ObserveDNS(9001, "api.example.invalid", []netip.Addr{netip.MustParseAddr("203.0.113.10")}, netmon.SourceDNSETW, now)
	mon.ObserveConnection(9001, "TCP", netip.MustParseAddr("192.0.2.2"), 52001, netip.MustParseAddr("203.0.113.10"), 443, now)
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
		name string
		tab  int
		view int
	}{
		{"live-program", netMonTabLive, netMonViewByProgram},
		{"live-detail", netMonTabLive, netMonViewDetails},
		{"history-program", netMonTabHistory, netMonViewByProgram},
		{"history-detail", netMonTabHistory, netMonViewDetails},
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
			} else if !strings.Contains(texts, "当前系统不支持本地程序网络请求监控") {
				t.Fatalf("%s (%s) missing unsupported platform hint; got:\n%s", mode.name, size.Name, texts)
			}
			nodes := readLayoutNodes(t, tester)
			assertNoHorizontalOverflow(t, nodes, size.Width)
			assertIconButtonsNamed(t, nodes)
		}
	}
}
