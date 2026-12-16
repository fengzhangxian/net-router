//go:build windows

package gateway

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

func buildLargeTestPolicy() *PolicySnapshot {
	directNIC := AdapterBinding{ID: "eth", Name: "Ethernet", Index: 22, LocalIP: netip.MustParseAddr("192.168.30.133")}
	wifiNIC := AdapterBinding{ID: "wifi", Name: "WLAN", Index: 9, LocalIP: netip.MustParseAddr("192.168.0.204")}
	vpnNIC := AdapterBinding{ID: "vpn1", Name: "OpenVPN", Index: 12, LocalIP: netip.MustParseAddr("10.8.0.11"), IsTunnel: true}

	domainRules := make([]DomainRule, 0, 400)
	for i := 0; i < 300; i++ {
		domainRules = append(domainRules, DomainRule{
			ID:     fmt.Sprintf("d-%d", i),
			Target: fmt.Sprintf("service-%d.corp-internal-%d.example.com", i, i%20),
			Kind:   "domain",
			Mode:   "direct",
		})
	}
	for i := 0; i < 100; i++ {
		domainRules = append(domainRules, DomainRule{
			ID:     fmt.Sprintf("ip-%d", i),
			Target: fmt.Sprintf("172.%d.%d.0/24", 16+(i/20), i%20),
			Kind:   "ip",
			Mode:   "direct",
		})
	}

	routeRules := make([]RouteRule, 0, 100)
	for i := 0; i < 50; i++ {
		routeRules = append(routeRules, RouteRule{
			ID:            fmt.Sprintf("rd-%d", i),
			Match:         fmt.Sprintf("db-%d.vpc-%d.internal.aws", i, i%10),
			Kind:          "domain",
			TargetAdapter: vpnNIC,
		})
	}
	for i := 0; i < 50; i++ {
		routeRules = append(routeRules, RouteRule{
			ID:            fmt.Sprintf("ri-%d", i),
			Match:         fmt.Sprintf("10.%d.0.0/16", 80+i),
			Kind:          "ip",
			TargetAdapter: vpnNIC,
		})
	}

	progRules := make([]ProgramRule, 0, 20)
	for i := 0; i < 20; i++ {
		progRules = append(progRules, ProgramRule{
			ID:      fmt.Sprintf("p-%d", i),
			Process: fmt.Sprintf("tool-%d.exe", i),
			Mode:    "direct",
		})
	}

	snap := &PolicySnapshot{
		Mode:                 "split",
		SelfPID:              1000,
		DirectNIC:            directNIC,
		ProxyUplinkNIC:       wifiNIC,
		ProxyTUNAdapter:      AdapterBinding{ID: "ptun", Name: "FlClash", Index: 75, LocalIP: netip.MustParseAddr("198.18.0.1"), IsTunnel: true},
		UpstreamProxyPIDs:    map[uint32]bool{44740: true},
		ExemptProxyProcesses: map[string]bool{"flclashcore.exe": true, "mihomo.exe": true},
		VPNProcesses:         map[string]bool{"openvpn.exe": true},
		ProgramRules:         progRules,
		DomainRules:          domainRules,
		RouteRules:           routeRules,
	}
	snap.Prepare()
	return snap
}

func BenchmarkDecide_500Rules_Miss(b *testing.B) {
	snap := buildLargeTestPolicy()
	req := FlowRequest{
		Proto: "tcp", DstIP: netip.MustParseAddr("142.251.154.119"), DstPort: 443,
		Domain: "www.google.com", PID: 7777, ProcessName: "chrome.exe",
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Decide(snap, req)
	}
}

func BenchmarkDecide_500Rules_DomainHit(b *testing.B) {
	snap := buildLargeTestPolicy()
	req := FlowRequest{
		Proto: "tcp", DstIP: netip.MustParseAddr("203.0.113.55"), DstPort: 443,
		Domain: "sub.service-299.corp-internal-19.example.com", PID: 7777, ProcessName: "chrome.exe",
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Decide(snap, req)
	}
}

func BenchmarkDecide_500Rules_IPHit(b *testing.B) {
	snap := buildLargeTestPolicy()
	req := FlowRequest{
		Proto: "tcp", DstIP: netip.MustParseAddr("10.129.42.10"), DstPort: 3306,
		PID: 7777, ProcessName: "dbeaver.exe",
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Decide(snap, req)
	}
}

func BenchmarkLookupTCPProcess4Tuple_Live(b *testing.B) {
	// Open a real loopback TCP socket pair so GetExtendedTcpTable finds our own PID.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				_, _ = io.Copy(io.Discard, conn)
				_ = conn.Close()
			}(c)
		}
	}()
	c, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	defer c.Close()

	laddr := c.LocalAddr().(*net.TCPAddr)
	raddr := c.RemoteAddr().(*net.TCPAddr)
	lip, _ := netip.AddrFromSlice(laddr.IP)
	rip, _ := netip.AddrFromSlice(raddr.IP)
	lport := uint16(laddr.Port)
	rport := uint16(raddr.Port)

	// Warm once.
	_, _ = LookupTCPProcess4Tuple(lip.Unmap(), lport, rip.Unmap(), rport)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = LookupTCPProcess4Tuple(lip.Unmap(), lport, rip.Unmap(), rport)
	}
}

func BenchmarkDNSHandleQuery_CacheHit(b *testing.B) {
	snap := buildLargeTestPolicy()
	ipCache := NewIPDomainCache()
	res := NewDNSResolver(func() *PolicySnapshot { return snap }, ipCache, nil)

	qMsg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 0x1234, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name:  dnsmessage.MustNewName("www.google.com."),
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
		}},
	}
	qWire, _ := qMsg.Pack()
	aMsg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 0x1234, Response: true, RecursionDesired: true, RecursionAvailable: true},
		Questions: qMsg.Questions,
		Answers: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{
				Name:  dnsmessage.MustNewName("www.google.com."),
				Type:  dnsmessage.TypeA,
				Class: dnsmessage.ClassINET,
				TTL:   60,
			},
			Body: &dnsmessage.AResource{A: [4]byte{142, 251, 154, 119}},
		}},
	}
	aWire, _ := aMsg.Pack()
	res.storeCache(dnsCacheKey{name: "www.google.com", qtype: dnsmessage.TypeA}, aWire, 60*time.Second)

	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out := res.HandleQuery(ctx, qWire, ProcessInfo{})
		if len(out) == 0 {
			b.Fatal("empty dns reply")
		}
	}
}

func BenchmarkNetstackE2E_TCPThroughput(b *testing.B) {
	// Measure end-to-end TCP throughput through our real gVisor buildNetstack -> relayBidirectional!
	var bindAdapter AdapterBinding
	ifaces, err := net.Interfaces()
	if err != nil {
		b.Skip(err)
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok {
				if v4 := ipNet.IP.To4(); v4 != nil && !v4.IsLoopback() && !v4.IsLinkLocalUnicast() {
					ip, _ := netip.AddrFromSlice(v4)
					bindAdapter = AdapterBinding{ID: ifc.Name, Name: ifc.Name, Index: uint32(ifc.Index), LocalIP: ip.Unmap()}
					break
				}
			}
		}
		if bindAdapter.Valid() {
			break
		}
	}
	if !bindAdapter.Valid() {
		b.Skip("no non-loopback IPv4 adapter")
	}

	const chunkBytes = 4 << 20 // 4 MiB per iteration
	payload := make([]byte, chunkBytes)
	ln, err := net.Listen("tcp4", net.JoinHostPort(bindAdapter.LocalIP.String(), "0"))
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)

	eng := NewEngine(Config{EnableNRPT: false})
	eng.UpdatePolicy(&PolicySnapshot{Mode: "wired", DirectByDefault: true, DirectNIC: bindAdapter})
	t := &testing.T{}
	cliStack, cleanup := newTestNetstackPair(t, eng)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, err := gonet.DialContextTCP(ctx, cliStack, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4(bindAdapter.LocalIP.As4()),
		Port: port,
	}, ipv4.ProtocolNumber)
	if err != nil {
		b.Fatal(err)
	}
	defer conn.Close()

	b.SetBytes(chunkBytes)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := conn.Write(payload); err != nil {
			b.Fatal(err)
		}
	}
}
