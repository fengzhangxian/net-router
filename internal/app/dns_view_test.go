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
	if err := tester.Click("透明网关"); err != nil {
		t.Fatal(err)
	}
	text := strings.Join(tester.Texts(), "\n")
	for _, label := range []string{"透明网关 DNS", "直连与 VPN 上游 DNS", "代理域名上游 DNS", "保存并应用 DNS"} {
		if !strings.Contains(text, label) {
			t.Fatalf("missing %s", label)
		}
	}
	if strings.Contains(text, "direct-nameserver") || strings.Contains(text, "proxy-server-nameserver") {
		t.Fatal("raw DNS keys exposed")
	}
}
