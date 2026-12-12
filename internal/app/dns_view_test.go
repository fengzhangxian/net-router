package app

import (
	"github.com/egoist/mygo/ui"
	"strings"
	"testing"
)

func TestDNSFormShowsFriendlyInputsWithoutRawYAML(t *testing.T) {
	a := newApp(Engine{Net: &fakeNetwork{State: fixture()}, Store: Store{Root: t.TempDir()}})
	a.wired = "Ethernet"
	a.wifi = "WLAN"
	a.dnsSettings = DNSSettings{Enabled: true, DirectServers: "192.168.30.1", NodeServers: "192.168.0.1", DomesticDirect: true}
	tester := ui.NewTester(a.view, 1180, 820)
	if err := tester.Click("设置"); err != nil {
		t.Fatal(err)
	}
	if err := tester.Click("网络与备份"); err != nil {
		t.Fatal(err)
	}
	if err := tester.Click("DNS 接管与自定义直连排除"); err != nil {
		t.Fatal(err)
	}
	text := strings.Join(tester.Texts(), "\n")
	for _, label := range []string{"直连流量", "代理节点", "自动使用该线路的 DNS", "保存并应用 DNS"} {
		if !strings.Contains(text, label) {
			t.Fatalf("missing %s", label)
		}
	}
	if strings.Contains(text, "direct-nameserver") || strings.Contains(text, "proxy-server-nameserver") {
		t.Fatal("raw DNS keys exposed")
	}
}
