package gateway

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func testPolicy() *PolicySnapshot {
	directNIC := AdapterBinding{ID: "eth", Name: "Ethernet", Index: 22, LocalIP: netip.MustParseAddr("192.168.30.133")}
	wifiNIC := AdapterBinding{ID: "wifi", Name: "WLAN", Index: 9, LocalIP: netip.MustParseAddr("192.168.0.204")}
	vpnNIC := AdapterBinding{ID: "vpn1", Name: "OpenVPN", Index: 12, LocalIP: netip.MustParseAddr("10.8.0.11"), IsTunnel: true}
	snap := &PolicySnapshot{
		Mode:                 "split",
		SelfPID:              1000,
		DirectNIC:            directNIC,
		ProxyUplinkNIC:       wifiNIC,
		UpstreamProxyAddr:    "127.0.0.1:7890",
		UpstreamProxyPort:    7890,
		UpstreamProxyPIDs:    map[uint32]bool{44740: true},
		ExemptProxyProcesses: map[string]bool{"flclashcore.exe": true, "mihomo.exe": true},
		VPNProcesses:         map[string]bool{"openvpn.exe": true},
		ProgramRules: []ProgramRule{
			{ID: "p1", Process: "Orca.exe", Mode: "direct"},
			{ID: "p2", Process: "curl.exe", Mode: "proxy"},
		},
		DomainRules: []DomainRule{
			{ID: "d1", Target: "db.internal.example", Kind: "domain", Mode: "direct"},
			{ID: "d2", Target: "corp.example", Kind: "domain", Mode: "direct"},
			{ID: "d3", Target: "10.0.0.0/8", Kind: "ip", Mode: "direct"},
		},
		RouteRules: []RouteRule{
			{ID: "r1", Match: "db.internal.example", Kind: "domain", TargetAdapter: vpnNIC, DNS: "223.5.5.5"},
			{ID: "r2", Match: "10.80.0.0/16", Kind: "ip", TargetAdapter: vpnNIC},
		},
	}
	snap.Prepare()
	return snap
}

func TestDecideAntiLoopAndPriority(t *testing.T) {
	snap := testPolicy()

	// 1. Proxy core process must ALWAYS bypass back to ProxyUplinkNIC (WLAN), never loop into proxy.
	d := Decide(snap, FlowRequest{
		Proto: "tcp", DstIP: netip.MustParseAddr("192.69.93.80"), DstPort: 443,
		PID: 44740, ProcessName: "FlClashCore.exe",
	})
	if d.Action != ActionDirect || d.Adapter.Name != "WLAN" {
		t.Fatalf("proxy core anti-loop failed: %+v", d)
	}
	if early, ok := DecideEarlyProcess(snap, FlowRequest{PID: 44740, ProcessName: "FlClashCore.exe"}); !ok || early.Action != ActionDirect || early.Adapter.Name != "WLAN" {
		t.Fatalf("DecideEarlyProcess failed for proxy core: ok=%t %+v", ok, early)
	}

	// 2. VPN daemon must bypass directly to DirectNIC.
	d = Decide(snap, FlowRequest{
		Proto: "udp", DstIP: netip.MustParseAddr("47.100.1.2"), DstPort: 1194,
		PID: 34504, ProcessName: "openvpn.exe",
	})
	if d.Action != ActionDirect || d.Adapter.Name != "Ethernet" {
		t.Fatalf("vpn daemon bypass failed: %+v", d)
	}

	// 3. Domain RouteRule (OpenVPN) beats duplicate direct DomainRule.
	d = Decide(snap, FlowRequest{
		Proto: "tcp", DstIP: netip.MustParseAddr("10.80.11.178"), DstPort: 3306,
		Domain: "db.internal.example", PID: 5000, ProcessName: "dbeaver.exe",
	})
	if d.Action != ActionDirect || d.Adapter.Name != "OpenVPN" {
		t.Fatalf("expected OpenVPN for domain route rule, got %+v", d)
	}

	// 4. Specific IP RouteRule (10.80.0.0/16) beats broader direct IP rule (10.0.0.0/8).
	d = Decide(snap, FlowRequest{
		Proto: "tcp", DstIP: netip.MustParseAddr("10.80.11.178"), DstPort: 3306,
		PID: 5000, ProcessName: "dbeaver.exe",
	})
	if d.Action != ActionDirect || d.Adapter.Name != "OpenVPN" {
		t.Fatalf("expected OpenVPN for 10.80.11.178, got %+v", d)
	}

	// 5. Program direct rule beats default proxy.
	d = Decide(snap, FlowRequest{
		Proto: "tcp", DstIP: netip.MustParseAddr("140.82.121.4"), DstPort: 443,
		Domain: "github.com", PID: 6000, ProcessName: "Orca.exe",
	})
	if d.Action != ActionDirect || d.Adapter.Name != "Ethernet" {
		t.Fatalf("expected direct Ethernet for Orca.exe, got %+v", d)
	}

	// 6. CGNAT / Tailscale 100.64.0.0/10 must stay direct, never proxied.
	d = Decide(snap, FlowRequest{
		Proto: "tcp", DstIP: netip.MustParseAddr("100.66.66.66"), DstPort: 53,
		PID: 7000, ProcessName: "chrome.exe",
	})
	if d.Action != ActionDirect || d.MatchedRule != "PRIVATE-LAN" {
		t.Fatalf("expected CGNAT direct, got %+v", d)
	}

	// 7. Unmatched public domain goes to upstream proxy in split mode.
	d = Decide(snap, FlowRequest{
		Proto: "tcp", DstIP: netip.MustParseAddr("140.82.121.4"), DstPort: 443,
		Domain: "github.com", PID: 7000, ProcessName: "chrome.exe",
	})
	if d.Action != ActionProxy || d.UpstreamProxy != "127.0.0.1:7890" {
		t.Fatalf("expected upstream proxy for github.com, got %+v", d)
	}
}

func buildTLSClientHelloWithPadding(host string, padLen int) []byte {
	sniEntry := make([]byte, 0, 3+len(host))
	sniEntry = append(sniEntry, 0x00)
	sniEntry = binary.BigEndian.AppendUint16(sniEntry, uint16(len(host)))
	sniEntry = append(sniEntry, host...)
	sniList := binary.BigEndian.AppendUint16(nil, uint16(len(sniEntry)))
	sniList = append(sniList, sniEntry...)
	sniExt := binary.BigEndian.AppendUint16(nil, 0x0000) // server_name
	sniExt = binary.BigEndian.AppendUint16(sniExt, uint16(len(sniList)))
	sniExt = append(sniExt, sniList...)

	var exts []byte
	if padLen > 0 {
		// Fake PQ key_share extension placed BEFORE server_name (like Chrome/Edge X25519MLKEM768)
		exts = binary.BigEndian.AppendUint16(exts, 0x0033)
		exts = binary.BigEndian.AppendUint16(exts, uint16(padLen))
		exts = append(exts, make([]byte, padLen)...)
	}
	exts = append(exts, sniExt...)

	hs := make([]byte, 38)
	hs[0] = 0x01 // ClientHello
	hs[4], hs[5] = 0x03, 0x03
	hs = append(hs, 0x00)
	hs = append(hs, 0x00, 0x02, 0x13, 0x01)
	hs = append(hs, 0x01, 0x00)
	hs = binary.BigEndian.AppendUint16(hs, uint16(len(exts)))
	hs = append(hs, exts...)

	rec := []byte{0x16, 0x03, 0x01}
	rec = binary.BigEndian.AppendUint16(rec, uint16(len(hs)))
	rec = append(rec, hs...)
	return rec
}

func TestSniffTLSSNIAndMultiSegmentPQTLS13(t *testing.T) {
	// 1. Minimal TLS ClientHello
	rec := buildTLSClientHelloWithPadding("api.github.com", 0)
	if got := extractTLSSNI(rec); got != "api.github.com" {
		t.Fatalf("extractTLSSNI got %q, want api.github.com", got)
	}

	// 2. Multi-segment PQ TLS 1.3 ClientHello (~1900B split across two TCP writes of 1400B + rest)
	pqRec := buildTLSClientHelloWithPadding("pq.cloudflare.com", 1800)
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() {
		_, _ = c1.Write(pqRec[:1400])
		time.Sleep(10 * time.Millisecond)
		_, _ = c1.Write(pqRec[1400:])
	}()
	gotSNI, wrapped := sniffTCPDomain(c2, 443)
	if gotSNI != "pq.cloudflare.com" {
		t.Fatalf("multi-segment PQ TLS 1.3 sniff got %q, want pq.cloudflare.com", gotSNI)
	}
	// Verify all peeked bytes replay intact without corruption.
	replayed := make([]byte, len(pqRec))
	if _, err := io.ReadFull(wrapped, replayed); err != nil {
		t.Fatalf("replay read error: %v", err)
	}
	if string(replayed) != string(pqRec) {
		t.Fatal("replayed PQ ClientHello bytes differed from original")
	}

	// 3. HTTP Host
	httpReq := []byte("GET / HTTP/1.1\r\nHost: example.com:8080\r\nUser-Agent: test\r\n\r\n")
	if got := extractHTTPHost(httpReq); got != "example.com" {
		t.Fatalf("extractHTTPHost got %q, want example.com", got)
	}
}

type closeWriteTrackerConn struct {
	net.Conn
	closedWrite atomic.Bool
}

func (c *closeWriteTrackerConn) CloseWrite() error {
	c.closedWrite.Store(true)
	return nil
}

func TestPrefixedConnPreservesCloseWrite(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	tracked := &closeWriteTrackerConn{Conn: c2}
	wrapped := net.Conn(&prefixedConn{Conn: tracked, prefix: []byte("abc")})
	cw, ok := wrapped.(interface{ CloseWrite() error })
	if !ok {
		t.Fatal("prefixedConn must implement CloseWrite() error")
	}
	if err := cw.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite error: %v", err)
	}
	if !tracked.closedWrite.Load() {
		t.Fatal("prefixedConn.CloseWrite did not forward to underlying conn")
	}
}

func TestDialBoundRefusesInvalidAdapterOnNonLoopback(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := DialBoundTCP(ctx, AdapterBinding{Name: "dead-nic"}, "1.1.1.1:443"); err == nil {
		t.Fatal("DialBoundTCP must refuse unbound dial to non-loopback target")
	}
	if _, err := DialBoundUDP(ctx, AdapterBinding{Name: "dead-nic"}, "1.1.1.1:53"); err == nil {
		t.Fatal("DialBoundUDP must refuse unbound dial to non-loopback target")
	}
}

func TestSOCKS5TCPDomainDial(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	gotHostCh := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var greet [3]byte
		_, _ = io.ReadFull(c, greet[:])
		_, _ = c.Write([]byte{0x05, 0x00})
		var hdr [4]byte
		_, _ = io.ReadFull(c, hdr[:])
		if hdr[3] == socks5AtypDomain {
			var l [1]byte
			_, _ = io.ReadFull(c, l[:])
			hostBuf := make([]byte, int(l[0]))
			_, _ = io.ReadFull(c, hostBuf)
			var p [2]byte
			_, _ = io.ReadFull(c, p[:])
			gotHostCh <- string(hostBuf)
		}
		_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80})
		_, _ = c.Write([]byte("OK"))
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := DialSOCKS5TCP(ctx, ln.Addr().String(), "github.com", 443)
	if err != nil {
		t.Fatalf("DialSOCKS5TCP: %v", err)
	}
	defer conn.Close()
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "OK" {
		t.Fatalf("read payload: %q %v", string(buf), err)
	}
	if got := <-gotHostCh; got != "github.com" {
		t.Fatalf("SOCKS5 server received host %q, want github.com", got)
	}
}

func TestDNSResolverPopulatesIPDomainCacheAndRejectsFakeIP(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var q dnsmessage.Message
			if q.Unpack(buf[:n]) != nil || len(q.Questions) == 0 {
				continue
			}
			resp := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: q.Header.ID, Response: true, RecursionDesired: true, RecursionAvailable: true},
				Questions: q.Questions,
				Answers: []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: [4]byte{10, 80, 11, 178}},
				}},
			}
			if wire, err := resp.Pack(); err == nil {
				_, _ = pc.WriteTo(wire, addr)
			}
		}
	}()

	prepared := false
	snap := testPolicy()
	snap.DirectNIC = AdapterBinding{} // loopback target allowed in tests
	snap.RouteRules[0].DNS = pc.LocalAddr().String()
	snap.DirectDNSServers = []string{pc.LocalAddr().String()}
	snap.ManagedDNSPrepare = func(_ context.Context, domain string, ips []netip.Addr, _ time.Duration) error {
		if domain == "db.internal.example" && len(ips) == 1 && ips[0].String() == "10.80.11.178" {
			prepared = true
		}
		return nil
	}

	ipCache := NewIPDomainCache()
	resolver := NewDNSResolver(func() *PolicySnapshot { return snap }, ipCache, nil)

	name, _ := dnsmessage.NewName("db.internal.example.")
	qMsg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 42, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	wire, _ := qMsg.Pack()
	ansWire := resolver.HandleQuery(context.Background(), wire, ProcessInfo{})
	ips, _, rcode, hasFake := extractIPv4Answers(ansWire, nil)
	if hasFake || rcode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0].String() != "10.80.11.178" {
		t.Fatalf("unexpected DNS answer: ips=%v rcode=%v fake=%t", ips, rcode, hasFake)
	}
	if !prepared {
		t.Fatal("expected ManagedDNSPrepare callback to be called")
	}
	if got := ipCache.Lookup(netip.MustParseAddr("10.80.11.178")); got != "db.internal.example" {
		t.Fatalf("expected IPDomainCache hit db.internal.example, got %q", got)
	}
}

func TestDNSServfailFailoverAndSingleflight(t *testing.T) {
	// Server 1 always returns SERVFAIL.
	badPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer badPC.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := badPC.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = badPC.WriteTo(buildDNSErrorReply(buf[:n], dnsmessage.RCodeServerFailure), addr)
		}
	}()

	// Server 2 returns healthy 1.2.3.4 after 25ms and counts total upstream hits.
	var upstreamHits atomic.Int32
	goodPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer goodPC.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := goodPC.ReadFrom(buf)
			if err != nil {
				return
			}
			upstreamHits.Add(1)
			var q dnsmessage.Message
			if q.Unpack(buf[:n]) != nil || len(q.Questions) == 0 {
				continue
			}
			time.Sleep(25 * time.Millisecond)
			resp := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: q.Header.ID, Response: true, RecursionDesired: true, RecursionAvailable: true},
				Questions: q.Questions,
				Answers: []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: [4]byte{1, 2, 3, 4}},
				}},
			}
			if wire, err := resp.Pack(); err == nil {
				_, _ = goodPC.WriteTo(wire, addr)
			}
		}
	}()

	snap := testPolicy()
	snap.DirectNIC = AdapterBinding{}
	snap.DirectByDefault = true
	snap.DirectDNSServers = []string{badPC.LocalAddr().String(), goodPC.LocalAddr().String()}
	resolver := NewDNSResolver(func() *PolicySnapshot { return snap }, NewIPDomainCache(), nil)

	// Fire 20 concurrent queries for the same domain -> must failover from badPC to goodPC AND coalesce via singleflight!
	var wg sync.WaitGroup
	name, _ := dnsmessage.NewName("Burst.Test.Example.")
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(id uint16) {
			defer wg.Done()
			qMsg := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
				Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
			}
			wire, _ := qMsg.Pack()
			ans := resolver.HandleQuery(context.Background(), wire, ProcessInfo{})
			ips, _, rcode, _ := extractIPv4Answers(ans, nil)
			if rcode != dnsmessage.RCodeSuccess || len(ips) != 1 || ips[0].String() != "1.2.3.4" {
				t.Errorf("query %d failed: ips=%v rcode=%v", id, ips, rcode)
			}
		}(uint16(100 + i))
	}
	wg.Wait()
	if hits := upstreamHits.Load(); hits > 2 {
		t.Fatalf("singleflight failed: 20 concurrent queries hit upstream %d times (want <=2)", hits)
	}
}

func TestDialUpstreamProxyHTTPConnectAndAutoFallback(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock http proxy: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, rErr := http.ReadRequest(br)
				if rErr != nil || req.Method != http.MethodConnect {
					_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\n\r\n")
					return
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\nHELLO:"+req.Host)
				buf := make([]byte, 32)
				if n, err := br.Read(buf); err == nil && n > 0 {
					_, _ = conn.Write(buf[:n])
				}
			}(c)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// 1. Explicit http:// scheme connects directly via HTTP CONNECT and preserves buffered server bytes.
	conn, err := DialUpstreamProxyTCPBound(ctx, "http://"+ln.Addr().String(), AdapterBinding{}, "www.google.com", 443)
	if err != nil {
		t.Fatalf("explicit http connect failed: %v", err)
	}
	_, _ = conn.Write([]byte("!"))
	got, _ := io.ReadAll(conn)
	_ = conn.Close()
	if string(got) != "HELLO:www.google.com:443!" {
		t.Fatalf("explicit http proxy got %q, want %q", string(got), "HELLO:www.google.com:443!")
	}

	// 2. Bare host:port automatically falls back from SOCKS5 to HTTP CONNECT when upstream is HTTP-only.
	conn2, err := DialUpstreamProxyTCPBound(ctx, ln.Addr().String(), AdapterBinding{}, "example.com", 443)
	if err != nil {
		t.Fatalf("bare host:port http fallback failed: %v", err)
	}
	_, _ = conn2.Write([]byte("?"))
	got2, _ := io.ReadAll(conn2)
	_ = conn2.Close()
	if string(got2) != "HELLO:example.com:443?" {
		t.Fatalf("bare host:port fallback got %q, want %q", string(got2), "HELLO:example.com:443?")
	}
}

func TestGatewayIPDomainCacheStickyCollision(t *testing.T) {
	cache := NewIPDomainCache()
	ip := netip.MustParseAddr("104.18.1.1")
	cache.Put(ip, "direct.example.com", 10*time.Minute)
	if _, collided := cache.LookupWithCollision(ip); collided {
		t.Fatal("single domain should not be marked collided")
	}
	cache.Put(ip, "proxy.example.com", 10*time.Minute)
	if _, collided := cache.LookupWithCollision(ip); !collided {
		t.Fatal("distinct domain on same CDN IP must set collided=true")
	}
	// Repeat refresh of the same domain must NOT clear collided while unexpired.
	cache.Put(ip, "proxy.example.com", 10*time.Minute)
	if _, collided := cache.LookupWithCollision(ip); !collided {
		t.Fatal("repeat lookup of same domain cleared sticky collided flag")
	}
}

func BenchmarkDecide(b *testing.B) {
	snap := testPolicy()
	req := FlowRequest{
		Proto: "tcp", DstIP: netip.MustParseAddr("140.82.121.4"), DstPort: 443,
		Domain: "api.github.com", PID: 7000, ProcessName: "chrome.exe",
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Decide(snap, req)
	}
}

func BenchmarkExtractTLSSNI(b *testing.B) {
	rec := buildTLSClientHelloWithPadding("api.github.com", 1800)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if extractTLSSNI(rec) == "" {
			b.Fatal("empty sni")
		}
	}
}

func BenchmarkIPDomainCacheLookup(b *testing.B) {
	cache := NewIPDomainCache()
	ip := netip.MustParseAddr("10.80.11.178")
	cache.Put(ip, "db.internal.example", 10*time.Minute)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if cache.Lookup(ip) == "" {
			b.Fatal("miss")
		}
	}
}
