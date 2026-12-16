//go:build windows

package gateway

import (
	"context"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"net-router/internal/network"
)

// TestLiveMachineGatewayComponents exercises non-elevated data-plane components
// against the local host's live adapters and optional local proxy / VPN.
// Guarded by NET_ROUTER_LIVE_ACCEPTANCE=1 so normal CI/unit runs stay offline.
// Optional env vars:
//   NET_ROUTER_LIVE_TEST_UPSTREAM   (default: auto-discover or 127.0.0.1:7890)
//   NET_ROUTER_LIVE_TEST_DOMAIN     (default: www.baidu.com)
//   NET_ROUTER_LIVE_TEST_VPN_PREFIX (e.g. 10.80. — enables bound VPN dial check)
//   NET_ROUTER_LIVE_TEST_VPN_PORT   (default: 443)
func TestLiveMachineGatewayComponents(t *testing.T) {
	if os.Getenv("NET_ROUTER_LIVE_ACCEPTANCE") != "1" {
		t.Skip("set NET_ROUTER_LIVE_ACCEPTANCE=1 to run live-machine data-plane verification")
	}

	snap, err := network.DefaultNetwork().Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}

	vpnPrefix := strings.TrimSpace(os.Getenv("NET_ROUTER_LIVE_TEST_VPN_PREFIX"))
	var ethAd, wifiAd, vpnAd network.Adapter
	vpnMatched := make(map[string]bool)
	if vpnPrefix != "" {
		for _, r := range snap.Routes {
			if strings.HasPrefix(r.Prefix, vpnPrefix) {
				vpnMatched[r.InterfaceID] = true
			}
		}
	}
	for _, ad := range snap.Adapters {
		if !ad.Up {
			continue
		}
		switch {
		case ad.Kind == "Ethernet" && ethAd.ID == "":
			ethAd = ad
		case ad.Kind == "Wi-Fi" && wifiAd.ID == "":
			wifiAd = ad
		case ad.Tunnel && vpnPrefix != "" && vpnMatched[ad.ID]:
			vpnAd = ad
		}
	}
	toBinding := func(ad network.Adapter) AdapterBinding {
		var ip netip.Addr
		for _, a := range ad.Addresses {
			if p, err := netip.ParsePrefix(a); err == nil && p.Addr().Is4() {
				ip = p.Addr()
				break
			}
		}
		return AdapterBinding{
			ID: ad.ID, Name: ad.Name, Index: ad.Index, LUID: ad.LUID,
			LocalIP: ip, DNSServers: ad.DNS, IsTunnel: ad.Tunnel,
		}
	}

	eth := toBinding(ethAd)
	wifi := toBinding(wifiAd)
	vpn := toBinding(vpnAd)
	t.Logf("Live adapters: Direct=%s(idx=%d ip=%v) Wifi=%s(idx=%d ip=%v) VPN=%s(idx=%d ip=%v)",
		eth.Name, eth.Index, eth.LocalIP, wifi.Name, wifi.Index, wifi.LocalIP, vpn.Name, vpn.Index, vpn.LocalIP)

	upstreamAddr := strings.TrimSpace(os.Getenv("NET_ROUTER_LIVE_TEST_UPSTREAM"))
	if upstreamAddr == "" {
		for _, ln := range DiscoverLocalProxyListeners(nil) {
			if ln.Protocol == "socks5" {
				upstreamAddr = ln.Addr
				break
			}
		}
	}
	testDomain := strings.TrimSpace(os.Getenv("NET_ROUTER_LIVE_TEST_DOMAIN"))
	if testDomain == "" {
		testDomain = "www.baidu.com"
	}
	if !strings.HasSuffix(testDomain, ".") {
		testDomain += "."
	}

	// 1. Live DNSResolver hedged failover + warm HTTP/2 reuse.
	name, _ := dnsmessage.NewName(testDomain)
	qTarget := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 77, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	wireTarget, _ := qTarget.Pack()

	resolver := NewDNSResolver(nil, NewIPDomainCache(), nil)
	defer resolver.Close()
	servers := chooseDNSServers(eth.DNSServers, []string{"https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query", "tls://223.5.5.5:853"})

	var resolvedTargetIP netip.Addr
	if eth.Valid() {
		ctx1, cancel1 := context.WithTimeout(context.Background(), 4*time.Second)
		t0 := time.Now()
		resp1, err1 := resolver.queryDirectServers(ctx1, eth, servers, wireTarget)
		cancel1()
		if err1 != nil {
			t.Fatalf("cold bound DoH/DoT DNS via %s failed: %v", eth.Name, err1)
		}
		ips, ttl, rcode, hasFake := extractIPv4Answers(resp1, nil)
		if hasFake || rcode != dnsmessage.RCodeSuccess || len(ips) == 0 {
			t.Fatalf("cold DNS bad answer: ips=%v rcode=%v fake=%t", ips, rcode, hasFake)
		}
		resolvedTargetIP = ips[0]
		t.Logf("PASS Cold Hedged DNS (%s -> %s) in %v: IPs=%v TTL=%v",
			eth.Name, testDomain, time.Since(t0).Round(time.Millisecond), ips, ttl)

		bName, _ := dnsmessage.NewName("example.com.")
		qWarm := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: 78, RecursionDesired: true},
			Questions: []dnsmessage.Question{{Name: bName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		}
		wireWarm, _ := qWarm.Pack()
		ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
		t1 := time.Now()
		resp2, err2 := resolver.queryDirectServers(ctx2, eth, servers, wireWarm)
		cancel2()
		if err2 != nil {
			t.Fatalf("warm bound DoH DNS failed: %v", err2)
		}
		bIPs, _, bRCode, bFake := extractIPv4Answers(resp2, nil)
		if bFake || bRCode != dnsmessage.RCodeSuccess || len(bIPs) == 0 {
			t.Fatalf("warm DNS bad answer: ips=%v rcode=%v fake=%t", bIPs, bRCode, bFake)
		}
		t.Logf("PASS Warm Keep-Alive DoH DNS (%s -> example.com) in %v: IPs=%v", eth.Name, time.Since(t1).Round(time.Millisecond), bIPs)
	}

	// 2. Optional bound TCP dial over configured VPN tunnel.
	if vpn.Valid() && resolvedTargetIP.IsValid() {
		vpnPort := uint16(443)
		if rawPort := strings.TrimSpace(os.Getenv("NET_ROUTER_LIVE_TEST_VPN_PORT")); rawPort != "" {
			if ap, err := netip.ParseAddrPort("127.0.0.1:" + rawPort); err == nil {
				vpnPort = ap.Port()
			}
		}
		target := netip.AddrPortFrom(resolvedTargetIP, vpnPort).String()
		dCtx, dCancel := context.WithTimeout(context.Background(), 5*time.Second)
		t1 := time.Now()
		conn, dErr := DialBoundTCP(dCtx, vpn, target)
		dCancel()
		if dErr != nil {
			t.Errorf("DialBoundTCP(%s -> %s) failed: %v", vpn.Name, target, dErr)
		} else {
			_ = conn.Close()
			t.Logf("PASS DialBoundTCP(%s -> %s) connected in %v", vpn.Name, target, time.Since(t1).Round(time.Millisecond))
		}
	}

	// 3. Live IP_UNICAST_IF bound TCP dial on physical adapters (anti-loop proof).
	for _, ad := range []AdapterBinding{eth, wifi} {
		if !ad.Valid() {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		t0 := time.Now()
		conn, err := DialBoundTCP(ctx, ad, "223.5.5.5:443")
		cancel()
		if err != nil {
			t.Errorf("DialBoundTCP(%s -> 223.5.5.5:443) failed: %v", ad.Name, err)
		} else {
			_ = conn.Close()
			t.Logf("PASS DialBoundTCP(%s -> 223.5.5.5:443) in %v", ad.Name, time.Since(t0).Round(time.Millisecond))
		}
	}

	if upstreamAddr == "" {
		t.Log("skipping local upstream proxy checks: no local proxy listener detected")
		return
	}

	// 4. Live SOCKS5 TCP (with ATYP=DOMAIN) + SOCKS5 TCP DNS + SOCKS5 UDP Associate via discovered/configured upstream.
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	t0 := time.Now()
	sConn, err := DialSOCKS5TCP(ctx, upstreamAddr, "1.1.1.1", 53)
	if err != nil {
		cancel()
		t.Fatalf("DialSOCKS5TCP(%s -> 1.1.1.1:53) failed: %v", upstreamAddr, err)
	}
	ghName, _ := dnsmessage.NewName("github.com.")
	q := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 88, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: ghName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	wire, _ := q.Pack()
	dnsResp, err := exchangeTCPDNSConn(ctx, sConn, wire)
	_ = sConn.Close()
	cancel()
	if err != nil {
		t.Fatalf("SOCKS5 TCP DNS query for github.com failed: %v", err)
	}
	ips, _, rcode, hasFake := extractIPv4Answers(dnsResp, nil)
	if hasFake || rcode != dnsmessage.RCodeSuccess || len(ips) == 0 {
		t.Fatalf("SOCKS5 TCP DNS returned bad answer: ips=%v rcode=%v fake=%t", ips, rcode, hasFake)
	}
	t.Logf("PASS SOCKS5 TCP DNS (%s -> 1.1.1.1:53) github.com in %v: IPs=%v", upstreamAddr, time.Since(t0).Round(time.Millisecond), ips)

	ctx2, cancel2 := context.WithTimeout(context.Background(), 6*time.Second)
	t1 := time.Now()
	domConn, err := DialSOCKS5TCP(ctx2, upstreamAddr, "github.com", 443)
	cancel2()
	if err != nil {
		t.Fatalf("DialSOCKS5TCP(ATYP=DOMAIN github.com:443) failed: %v", err)
	}
	_ = domConn.Close()
	t.Logf("PASS DialSOCKS5TCP(ATYP=DOMAIN github.com:443) in %v", time.Since(t1).Round(time.Millisecond))

	ctx3, cancel3 := context.WithTimeout(context.Background(), 5*time.Second)
	t2 := time.Now()
	udpSess, err := OpenSOCKS5UDP(ctx3, upstreamAddr)
	cancel3()
	if err != nil {
		t.Fatalf("OpenSOCKS5UDP(%s) failed: %v", upstreamAddr, err)
	}
	defer udpSess.Close()
	if err := udpSess.SendTo("1.1.1.1", 53, wire); err != nil {
		t.Fatalf("SOCKS5 UDP SendTo failed: %v", err)
	}
	buf := make([]byte, 4096)
	_, _, payload, err := udpSess.ReadFrom(buf, 4*time.Second)
	if err != nil || len(payload) < 12 {
		t.Fatalf("SOCKS5 UDP ReadFrom failed: len=%d err=%v", len(payload), err)
	}
	uIPs, _, uRCode, uFake := extractIPv4Answers(payload, nil)
	if uFake || uRCode != dnsmessage.RCodeSuccess || len(uIPs) == 0 {
		t.Fatalf("SOCKS5 UDP DNS bad answer: ips=%v rcode=%v fake=%t", uIPs, uRCode, uFake)
	}
	t.Logf("PASS SOCKS5 UDP Associate (%s -> 1.1.1.1:53) in %v: IPs=%v", upstreamAddr, time.Since(t2).Round(time.Millisecond), uIPs)
}
