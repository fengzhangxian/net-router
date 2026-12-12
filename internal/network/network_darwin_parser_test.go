package network

import "testing"

func TestParseDarwinHardwarePortsAndServiceOrder(t *testing.T) {
	hwRaw := `
Hardware Port: USB 10/100/1000 LAN
Device: en5
Ethernet Address: 00:e0:4c:68:01:22

Hardware Port: Wi-Fi
Device: en0
Ethernet Address: a4:83:e7:11:22:33

Hardware Port: Thunderbolt Bridge
Device: bridge0
Ethernet Address: 36:5b:1c:00:11:22
`
	ports := parseDarwinHardwarePorts(hwRaw)
	if len(ports) != 3 {
		t.Fatalf("expected 3 hardware ports, got %d", len(ports))
	}
	if ports["en0"].Port != "Wi-Fi" || ports["en5"].Port != "USB 10/100/1000 LAN" {
		t.Fatalf("unexpected hardware port mapping: %+v", ports)
	}

	orderRaw := `An asterisk (*) denotes that a network service is disabled.
(1) USB 10/100/1000 LAN
(Hardware Port: USB 10/100/1000 LAN, Device: en5)

(2) Wi-Fi
(Hardware Port: Wi-Fi, Device: en0)

(*) Thunderbolt Bridge
(Hardware Port: Thunderbolt Bridge, Device: bridge0)
`
	services := parseDarwinServiceOrder(orderRaw)
	if len(services) != 3 {
		t.Fatalf("expected 3 network services, got %d", len(services))
	}
	if services[0].Device != "en5" || services[0].Order != 1 || services[0].Disabled {
		t.Fatalf("unexpected first service: %+v", services[0])
	}
	if services[1].Device != "en0" || services[1].Order != 2 || services[1].Name != "Wi-Fi" {
		t.Fatalf("unexpected second service: %+v", services[1])
	}
	if !services[2].Disabled || services[2].Device != "bridge0" {
		t.Fatalf("expected disabled bridge0 service, got %+v", services[2])
	}
}

func TestClassifyDarwinAdapter(t *testing.T) {
	cases := []struct {
		device   string
		port     string
		lo       bool
		p2p      bool
		wantKind string
		wantTun  bool
		wantLo   bool
	}{
		{"en0", "Wi-Fi", false, false, "Wi-Fi", false, false},
		{"en5", "USB 10/100/1000 LAN", false, false, "Ethernet", false, false},
		{"utun3", "", false, true, "Virtual", true, false},
		{"wg0", "", false, true, "Virtual", true, false},
		{"lo0", "", true, false, "Virtual", false, true},
		{"bridge0", "Thunderbolt Bridge", false, false, "Virtual", false, false},
		{"awdl0", "", false, false, "Virtual", false, false},
	}
	for _, tc := range cases {
		kind, _, tun, lo := classifyDarwinAdapter(tc.device, tc.port, tc.lo, tc.p2p)
		if kind != tc.wantKind || tun != tc.wantTun || lo != tc.wantLo {
			t.Errorf("classifyDarwinAdapter(%q, %q) = (%q, tun=%t, lo=%t), want (%q, tun=%t, lo=%t)",
				tc.device, tc.port, kind, tun, lo, tc.wantKind, tc.wantTun, tc.wantLo)
		}
	}
}

func TestParseDarwinScutilDNS(t *testing.T) {
	raw := `DNS configuration

resolver #1
  nameserver[0] : 192.168.30.1
  nameserver[1] : 223.5.5.5
  flags    : Request A records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 192.168.30.1
  if_index : 15 (en5)
  flags    : Scoped, Request A records

resolver #2
  nameserver[0] : 192.168.0.1
  nameserver[1] : fe80::1%en0
  if_index : 14 (en0)
  flags    : Scoped, Request A records
`
	byDev, def := parseDarwinScutilDNS(raw)
	if len(def) != 2 || def[0] != "192.168.30.1" || def[1] != "223.5.5.5" {
		t.Fatalf("unexpected default DNS: %v", def)
	}
	if len(byDev["en5"]) != 1 || byDev["en5"][0] != "192.168.30.1" {
		t.Fatalf("unexpected en5 DNS: %v", byDev["en5"])
	}
	if len(byDev["en0"]) != 2 || byDev["en0"][0] != "192.168.0.1" || byDev["en0"][1] != "fe80::1" {
		t.Fatalf("unexpected en0 DNS: %v", byDev["en0"])
	}
}

func TestParseDarwinNetstatRoutes(t *testing.T) {
	adapters := map[string]Adapter{
		"en5":   {ID: "en5", Name: "USB LAN", LUID: 15, Metric: 10},
		"en0":   {ID: "en0", Name: "Wi-Fi", LUID: 14, Metric: 20},
		"utun4": {ID: "utun4", Name: "utun4", LUID: 22, Metric: 15},
	}

	v4Raw := `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.30.1       UGScg                 en5
default            192.168.0.1        UGScIg                en0
10.80/16           10.8.0.1           UGSc                utun4
192.168.30         link#15            UCS                   en5
192.168.30.1       aa:bb:cc:dd:ee:ff  UHLWIir               en5   1198
198.18/15          link#22            UCS                 utun4
223.5.5.5          192.168.30.1       UGHS                  en5
`
	routes := parseDarwinNetstatRoutes(v4Raw, false, adapters)
	found := map[string]Route{}
	for _, r := range routes {
		found[r.InterfaceID+"|"+r.Prefix] = r
	}
	if r, ok := found["en5|0.0.0.0/0"]; !ok || r.NextHop != "192.168.30.1" || r.Metric != 10 {
		t.Fatalf("missing or wrong primary default route: %+v", r)
	}
	if r, ok := found["en0|0.0.0.0/0"]; !ok || r.NextHop != "192.168.0.1" || r.Metric != 40 {
		t.Fatalf("expected scoped en0 default route metric 40, got %+v", r)
	}
	if r, ok := found["utun4|10.80.0.0/16"]; !ok || r.NextHop != "10.8.0.1" {
		t.Fatalf("missing abbreviated CIDR route 10.80/16: %+v", r)
	}
	if r, ok := found["utun4|198.18.0.0/15"]; !ok || r.NextHop != "0.0.0.0" {
		t.Fatalf("missing fake-ip on-link route 198.18/15: %+v", r)
	}
	if r, ok := found["en5|223.5.5.5/32"]; !ok || r.NextHop != "192.168.30.1" {
		t.Fatalf("missing /32 host route: %+v", r)
	}

	v6Raw := `Routing tables

Internet6:
Destination                             Gateway                         Flags         Netif Expire
default                                 fe80::1%en0                     UGcg            en0
fe80::%en0/64                           link#14                         UCI             en0
`
	v6Routes := parseDarwinNetstatRoutes(v6Raw, true, adapters)
	if len(v6Routes) != 2 {
		t.Fatalf("expected 2 IPv6 routes, got %d: %+v", len(v6Routes), v6Routes)
	}
	if v6Routes[0].Prefix != "::/0" || v6Routes[0].NextHop != "fe80::1" {
		t.Fatalf("unexpected IPv6 default route: %+v", v6Routes[0])
	}
}

func TestParseDarwinNetstatBytes(t *testing.T) {
	raw := `Name       Mtu   Network       Address            Ipkts Ierrs     Ibytes    Opkts Oerrs     Obytes  Coll
lo0        16384 <Link#1>                        12045     0    2048000    12045     0    2048000     0
lo0        16384 127           127.0.0.1         12045     -    2048000    12045     -    2048000     -
en0        1500  <Link#14>     a4:83:e7:11:22:33  9000     0   15000000     8000     0    4000000     0
en0        1500  192.168.0     192.168.0.204      9000     -   15000000     8000     -    4000000     -
utun4      1500  <Link#22>                        5000     0    9000000     4500     0    3000000     0
`
	totals := ParseDarwinNetstatBytes(raw)
	if totals["en0"] != 19000000 {
		t.Fatalf("expected en0 total 19000000, got %d", totals["en0"])
	}
	if totals["utun4"] != 12000000 {
		t.Fatalf("expected utun4 total 12000000 (MAC-less column shift), got %d", totals["utun4"])
	}
	if totals["lo0"] != 4096000 {
		t.Fatalf("expected lo0 total 4096000, got %d", totals["lo0"])
	}
}
