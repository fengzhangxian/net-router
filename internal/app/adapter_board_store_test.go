package app

import (
	"os"
	"strings"
	"testing"

	"github.com/egoist/mygo/ui"
	"net-router/internal/network"
)

func TestBoardViewPersistsHiddenGroupsAndSort(t *testing.T) {
	root := t.TempDir()
	if err := saveBoardView(root, map[string]bool{"id:a": true, "id:b": false}, boardSortRules); err != nil {
		t.Fatalf("save: %v", err)
	}
	hidden, sortMode := loadBoardView(root)
	if !hidden["id:a"] || hidden["id:b"] {
		t.Fatalf("hidden keys: %+v", hidden)
	}
	if sortMode != boardSortRules {
		t.Fatalf("sort = %d", sortMode)
	}
	if err := os.WriteFile(boardViewPath(root), []byte(`{"Version":99}`), 0o600); err != nil {
		t.Fatal(err)
	}
	hidden, sortMode = loadBoardView(root)
	if len(hidden) != 0 || sortMode != boardSortOnline {
		t.Fatalf("unknown version not ignored: %+v %d", hidden, sortMode)
	}
}

func TestBoardAdapterNetworkPicksRoutableIPv4AndGateway(t *testing.T) {
	adapter := network.Adapter{ID: "eth", Name: "以太网", Addresses: []string{"fe80::1/64", "169.254.3.4/16", "10.80.0.20/24"}}
	routes := []network.Route{
		{InterfaceID: "other", InterfaceName: "其它", Prefix: "0.0.0.0/0", NextHop: "192.168.1.1"},
		{InterfaceID: "eth", InterfaceName: "以太网", Prefix: "0.0.0.0/0", NextHop: "10.80.0.1"},
	}
	ip, gateway := boardAdapterNetwork(adapter, routes)
	if ip != "10.80.0.20" || gateway != "10.80.0.1" {
		t.Fatalf("ip=%q gateway=%q", ip, gateway)
	}
}

func TestBoardHideIconWritesPreferences(t *testing.T) {
	a := newRuleEditTestApp(t)
	a.snapshot = testNetworkSnapshot()
	tester := ui.NewTester(a.adapterRulesPage, 1180, 860)
	if _, ok := tester.Find("网卡分组 id:nic-1"); !ok {
		t.Fatal("nic-1 missing before hiding")
	}
	if err := tester.Click("隐藏此网卡；可从顶部“隐藏”分组恢复"); err != nil {
		t.Fatal(err)
	}
	hidden, _ := loadBoardView(a.engine.Store.Root)
	if !hidden["id:nic-1"] {
		t.Fatalf("hide not persisted: %+v", hidden)
	}
}

func TestBoardCardShowsAddressAndGateway(t *testing.T) {
	a := newRuleEditTestApp(t)
	a.snapshot = testNetworkSnapshot()
	a.snapshot.Routes = []network.Route{{InterfaceID: "nic-1", InterfaceName: "Ethernet", Prefix: "0.0.0.0/0", NextHop: "192.168.20.1"}}
	tester := ui.NewTester(a.adapterRulesPage, 1180, 860)
	texts := tester.Texts()
	if !containsText(texts, "192.168.20.5") || !containsText(texts, "网关 192.168.20.1") {
		t.Fatalf("card lacks address or gateway: %v", texts)
	}
}

func containsText(texts []string, want string) bool {
	for _, text := range texts {
		if strings.Contains(text, want) {
			return true
		}
	}
	return false
}
