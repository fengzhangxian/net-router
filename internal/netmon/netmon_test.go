package netmon

import (
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type fakeBackend struct {
	supported     bool
	sniEnabled    bool
	running       bool
	procs         map[uint32][2]string
	preloadedHost map[netip.Addr]string
}

func (f *fakeBackend) Start(_ *Monitor, enableSNI bool) error {
	f.running = true
	f.sniEnabled = enableSNI
	return nil
}
func (f *fakeBackend) Stop() { f.running = false }
func (f *fakeBackend) SetSNIEnabled(enabled bool) error {
	f.sniEnabled = enabled
	return nil
}
func (f *fakeBackend) QueryProcess(pid uint32) (string, string) {
	if p, ok := f.procs[pid]; ok {
		return p[0], p[1]
	}
	return "", ""
}
func (f *fakeBackend) PreloadSystemState(m *Monitor) int {
	if len(f.preloadedHost) > 0 {
		m.ObserveHosts(f.preloadedHost)
		return len(f.preloadedHost)
	}
	return 0
}
func (f *fakeBackend) Supported() bool { return f.supported }

func buildTestTLSClientHello(sni string) []byte {
	nameBytes := []byte(sni)
	// SNI extension body: list_len(2) + type(1)=0 + name_len(2) + name
	sniExtBody := make([]byte, 2+1+2+len(nameBytes))
	binary.BigEndian.PutUint16(sniExtBody[0:2], uint16(1+2+len(nameBytes)))
	sniExtBody[2] = 0x00
	binary.BigEndian.PutUint16(sniExtBody[3:5], uint16(len(nameBytes)))
	copy(sniExtBody[5:], nameBytes)

	// Extension header: type(2)=0x0000 + len(2) + body
	exts := make([]byte, 4+len(sniExtBody))
	binary.BigEndian.PutUint16(exts[0:2], 0x0000)
	binary.BigEndian.PutUint16(exts[2:4], uint16(len(sniExtBody)))
	copy(exts[4:], sniExtBody)

	// Handshake ClientHello body:
	// version(2) + random(32) + sessLen(1)=0 + cipherLen(2)=2 + cipher(2) + compLen(1)=1 + comp(1)=0 + extTotalLen(2) + exts
	body := make([]byte, 2+32+1+2+2+1+1+2+len(exts))
	body[0], body[1] = 0x03, 0x03
	pos := 34
	body[pos] = 0 // sessLen
	pos++
	binary.BigEndian.PutUint16(body[pos:pos+2], 2)
	pos += 2
	body[pos], body[pos+1] = 0x13, 0x01
	pos += 2
	body[pos] = 1
	pos++
	body[pos] = 0
	pos++
	binary.BigEndian.PutUint16(body[pos:pos+2], uint16(len(exts)))
	pos += 2
	copy(body[pos:], exts)

	// Handshake header(4): type(1)=0x01 + len(3)
	hs := make([]byte, 4+len(body))
	hs[0] = 0x01
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	// TLS record header(5): 0x16 0x03 0x01 + len(2)
	rec := make([]byte, 5+len(hs))
	rec[0], rec[1], rec[2] = 0x16, 0x03, 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func buildTestDNSResponse(domain string, ip [4]byte) []byte {
	var buf []byte
	// Header: ID(2), Flags(2)=0x8180, QD(2)=1, AN(2)=1, NS(2)=0, AR(2)=0
	buf = append(buf, 0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0)
	// Question name
	for _, label := range splitDot(domain) {
		buf = append(buf, byte(len(label)))
		buf = append(buf, []byte(label)...)
	}
	buf = append(buf, 0x00) // root
	buf = append(buf, 0, 1, 0, 1) // QTYPE=A, QCLASS=IN
	// Answer: pointer to offset 12 (0xC00C), TYPE=A(1), CLASS=IN(1), TTL=60, RDLEN=4, RDATA
	buf = append(buf, 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
	buf = append(buf, ip[:]...)
	return buf
}

func splitDot(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '.' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

func TestParsersSNIHTTPDNS(t *testing.T) {
	ch := buildTestTLSClientHello("Api.Example.COM")
	if got := parseTLSSNI(ch); got != "api.example.com" {
		t.Fatalf("parseTLSSNI = %q, want api.example.com", got)
	}

	httpReq := []byte("GET /health HTTP/1.1\r\nHost: Portal.Example.ORG:8080\r\nUser-Agent: test\r\n\r\n")
	if got := parseHTTPHost(httpReq); got != "portal.example.org" {
		t.Fatalf("parseHTTPHost = %q, want portal.example.org", got)
	}

	dnsResp := buildTestDNSResponse("svc.example.net", [4]byte{203, 0, 113, 10})
	dom, ips := parseDNSResponse(dnsResp)
	if dom != "svc.example.net" || len(ips) != 1 || ips[0].String() != "203.0.113.10" {
		t.Fatalf("parseDNSResponse = (%q, %v)", dom, ips)
	}

	parsed := extractIPsFromDNSResult("type: 5 cdn.example.net;::ffff:198.51.100.2;203.0.113.9;")
	if len(parsed) != 2 || parsed[0].String() != "198.51.100.2" || parsed[1].String() != "203.0.113.9" {
		t.Fatalf("extractIPsFromDNSResult = %v", parsed)
	}

	hosts := parseHostsContent("# comment\n127.0.0.1 localhost\n203.0.113.55 intra.example.local # corp\n")
	if got := hosts[netip.MustParseAddr("203.0.113.55")]; got != "intra.example.local" {
		t.Fatalf("parseHostsContent = %q", got)
	}

	displayDNS := `
    www.example.com
    ----------------------------------------
    Record Name . . . . . : www.example.com
    Record Type . . . . . : 5
    CNAME Record  . . . . : edge.cdn.example.net

    Record Name . . . . . : edge.cdn.example.net
    Record Type . . . . . : 1
    A (Host) Record . . . : 203.0.113.88

    1.0.0.127.in-addr.arpa.
    ----------------------------------------
    PTR Record  . . . . . : localhost
`
	cached := parseDisplayDNSOutput(displayDNS)
	if ips := cached["www.example.com"]; len(ips) != 1 || ips[0].String() != "203.0.113.88" {
		t.Fatalf("parseDisplayDNSOutput = %+v", cached)
	}
}

func TestMonitorCorrelationSNIOverrideAndShortLivedProcess(t *testing.T) {
	dir := t.TempDir()
	fb := &fakeBackend{supported: true}
	mon := newWithBackend(Config{
		DataDir:         dir,
		RetentionDays:   7,
		MaxLiveEvents:   100,
		EnablePacketSNI: true,
		FlushInterval:   time.Hour,
	}, fb)

	if err := mon.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer mon.Stop()

	now := time.Now()
	// 1. Short-lived process registered via ProcessStart before exiting (QueryProcess returns empty).
	mon.ObserveProcess(4242, "curl.exe", `C:\Windows\System32\curl.exe`, now)

	// 2. Shared CDN IP resolved via DNS-ETW for domain A.
	cdnIP := netip.MustParseAddr("203.0.113.50")
	srcIP := netip.MustParseAddr("192.0.2.10")
	mon.ObserveDNS(4242, "a.cdn.example", []netip.Addr{cdnIP}, SourceDNSETW, now)

	// 3. Connection 1 connects to cdnIP:443 -> initially tagged with a.cdn.example via DNS.
	mon.ObserveConnection(4242, "TCP", srcIP, 50001, cdnIP, 443, now)
	// Repeated TCP Send on same 5-tuple must not duplicate live events or inflate count.
	mon.ObserveConnection(4242, "TCP", srcIP, 50001, cdnIP, 443, now.Add(10*time.Millisecond))

	// 4. Connection 2 connects to SAME cdnIP:443 with a different ephemeral port,
	//    then SNI arrives revealing it actually visited b.cdn.example (bypassing DNS).
	mon.ObserveConnection(4242, "TCP", srcIP, 50002, cdnIP, 443, now.Add(20*time.Millisecond))
	mon.ObservePacketHost("TCP", srcIP, 50002, cdnIP, 443, "b.cdn.example", SourceSNI, now.Add(25*time.Millisecond))

	snap := mon.LiveSnapshot(Filter{})
	if len(snap.Events) != 2 {
		t.Fatalf("expected 2 deduplicated TCP events, got %d: %+v", len(snap.Events), snap.Events)
	}
	if snap.Events[0].Process != "curl.exe" || snap.Events[0].ProcessPath != `C:\Windows\System32\curl.exe` {
		t.Fatalf("short-lived process lost name/path: %+v", snap.Events[0])
	}
	if snap.Events[0].Domain != "b.cdn.example" || snap.Events[0].DomainSource != SourceSNI {
		t.Fatalf("expected SNI override on flow 2, got %+v", snap.Events[0])
	}
	if snap.Events[1].Domain != "a.cdn.example" || snap.Events[1].DomainSource != SourceDNSETW {
		t.Fatalf("expected DNS domain on flow 1, got %+v", snap.Events[1])
	}

	if len(snap.Programs) != 1 || snap.Programs[0].UniqueDomains != 2 || snap.Programs[0].RequestCount != 2 {
		t.Fatalf("unexpected program summary: %+v", snap.Programs)
	}

	// Verify persistence to disk and history loading.
	hist, err := mon.HistorySnapshot(7, Filter{Query: "b.cdn"})
	if err != nil {
		t.Fatalf("HistorySnapshot: %v", err)
	}
	if len(hist.Records) != 1 || hist.Records[0].Domain != "b.cdn.example" || hist.Records[0].Count != 1 {
		t.Fatalf("unexpected filtered history: %+v", hist.Records)
	}
}

func TestHistoryStoreRetentionAndClear(t *testing.T) {
	dir := t.TempDir()
	store := NewHistoryStore(dir)
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.Local)

	oldDay := now.AddDate(0, 0, -10).Format(dateLayout)
	recentDay := now.AddDate(0, 0, -2).Format(dateLayout)
	today := now.Format(dateLayout)

	for _, day := range []string{oldDay, recentDay, today} {
		err := store.MergeDay(day, []AggregatedRecord{{
			Process:      "app.exe",
			Protocol:     "TCP",
			Domain:       day + ".example.com",
			DstIP:        "198.51.100.1",
			DstPort:      443,
			DomainSource: SourceSNI,
			Count:        3,
			FirstSeen:    now,
			LastSeen:     now,
		}})
		if err != nil {
			t.Fatalf("MergeDay(%s): %v", day, err)
		}
	}

	if err := store.Prune(now, 7); err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, oldDay+".json")); !os.IsNotExist(err) {
		t.Fatalf("expected old file %s.json to be pruned", oldDay)
	}

	snap, err := store.Load(now, 7, Filter{})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(snap.Dates) != 2 || len(snap.Records) != 2 {
		t.Fatalf("expected 2 recent days and records, got dates=%v records=%d", snap.Dates, len(snap.Records))
	}

	if err := store.Clear(); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	snapAfter, err := store.Load(now, 7, Filter{})
	if err != nil {
		t.Fatalf("Load after Clear: %v", err)
	}
	if len(snapAfter.Records) != 0 {
		t.Fatalf("expected empty history after Clear, got %d", len(snapAfter.Records))
	}
}

func TestPortFilterAndEmptyDomainConsolidation(t *testing.T) {
	dir := t.TempDir()
	store := NewHistoryStore(dir)
	now := time.Now()
	day := now.Format(dateLayout)

	// Unambiguous IP (one empty + one named) should fold into one row (count 5).
	// Shared CDN IP (one empty + two distinct domains) must NOT fold blindly.
	err := store.MergeDay(day, []AggregatedRecord{
		{Process: "app.exe", Protocol: "TCP", Domain: "", DstIP: "203.0.113.10", DstPort: 443, Count: 2, FirstSeen: now.Add(-time.Minute), LastSeen: now},
		{Process: "app.exe", Protocol: "TCP", Domain: "api.example.com", DstIP: "203.0.113.10", DstPort: 443, DomainSource: SourceSNI, Count: 3, FirstSeen: now, LastSeen: now},
		{Process: "app.exe", Protocol: "TCP", Domain: "", DstIP: "203.0.113.20", DstPort: 5055, Count: 1, FirstSeen: now, LastSeen: now},
		{Process: "app.exe", Protocol: "TCP", Domain: "a.cdn.example", DstIP: "203.0.113.20", DstPort: 5055, DomainSource: SourceSNI, Count: 1, FirstSeen: now, LastSeen: now},
		{Process: "app.exe", Protocol: "TCP", Domain: "b.cdn.example", DstIP: "203.0.113.20", DstPort: 5055, DomainSource: SourceSNI, Count: 1, FirstSeen: now, LastSeen: now},
	})
	if err != nil {
		t.Fatalf("MergeDay: %v", err)
	}

	snap, err := store.Load(now, 7, Filter{})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(snap.Records) != 4 {
		t.Fatalf("expected 4 records (1 folded + 3 shared-CDN), got %d: %+v", len(snap.Records), snap.Records)
	}
	for _, r := range snap.Records {
		if r.DstIP == "203.0.113.10" {
			if r.Domain != "api.example.com" || r.Count != 5 {
				t.Fatalf("expected folded count=5 for api.example.com, got %+v", r)
			}
		}
	}

	// Port filter must match ":5055" and "5055".
	portSnap, err := store.Load(now, 7, Filter{Query: "5055"})
	if err != nil {
		t.Fatalf("Load port filter: %v", err)
	}
	if len(portSnap.Records) != 3 {
		t.Fatalf("expected 3 records matching port 5055, got %d", len(portSnap.Records))
	}
}

func TestMonitorRouteResolverTrafficSpeedAndSNIUpgrade(t *testing.T) {
	dir := t.TempDir()
	fb := &fakeBackend{supported: true}
	mon := newWithBackend(Config{
		DataDir:         dir,
		RetentionDays:   7,
		MaxLiveEvents:   100,
		EnablePacketSNI: true,
		FlushInterval:   time.Hour,
	}, fb)

	now := time.Now()
	srcIP := netip.MustParseAddr("198.19.254.1")
	dstIP := netip.MustParseAddr("203.0.113.40")
	mon.ObserveProcess(5151, "browser.exe", `C:\Apps\browser.exe`, now)

	// 1. Connection observed before route resolver is attached -> initially empty route.
	mon.ObserveConnection(5151, "TCP", srcIP, 55001, dstIP, 443, now)
	mon.SetRouteResolver(func(q RouteQuery) RouteInfo {
		if q.Domain == "proxy.example.invalid" {
			return RouteInfo{Path: "代理 → WLAN", Kind: "proxy", Detail: "路由路径：透明网关 → 上游代理 → WLAN"}
		}
		return RouteInfo{Path: "直连 → Eth0", Kind: "direct", Detail: "路由路径：透明网关 → 直连 → Eth0"}
	})
	mon.BackfillEmptyRoutes()

	snap := mon.LiveSnapshot(Filter{})
	if len(snap.Events) != 1 || snap.Events[0].RoutePath != "直连 → Eth0" || snap.Events[0].RouteKind != "direct" {
		t.Fatalf("expected backfilled direct route, got %+v", snap.Events)
	}

	// 2. Record TX (forward 5-tuple) and RX (reversed 5-tuple, matching Windows ETW Recv).
	mon.ObserveTraffic("TCP", srcIP, 55001, dstIP, 443, 16*1024, 0, now)
	mon.ObserveTraffic("TCP", dstIP, 443, srcIP, 55001, 0, 128*1024, now)

	// 3. SNI reveals proxy.example.invalid -> route must re-resolve to proxy AND keep traffic/speed.
	mon.ObservePacketHost("TCP", srcIP, 55001, dstIP, 443, "proxy.example.invalid", SourceSNI, now)

	snap = mon.LiveSnapshot(Filter{})
	if len(snap.Records) != 1 {
		t.Fatalf("expected 1 upgraded record, got %d: %+v", len(snap.Records), snap.Records)
	}
	rec := snap.Records[0]
	if rec.RoutePath != "代理 → WLAN" || rec.RouteKind != "proxy" {
		t.Fatalf("expected upgraded proxy route, got %+v", rec)
	}
	if rec.BytesUp != 16*1024 || rec.BytesDown != 128*1024 {
		t.Fatalf("expected preserved TX/RX bytes (16KB/128KB), got up=%d down=%d", rec.BytesUp, rec.BytesDown)
	}
	if rec.SpeedUpBPS <= 0 || rec.SpeedDownBPS <= 0 {
		t.Fatalf("expected positive live speeds, got up=%.1f down=%.1f", rec.SpeedUpBPS, rec.SpeedDownBPS)
	}
	if len(snap.Events) != 1 || snap.Events[0].RoutePath != "代理 → WLAN" || snap.Events[0].SpeedDownBPS <= 0 {
		t.Fatalf("expected live event route & speed, got %+v", snap.Events)
	}
	if len(snap.Programs) != 1 || snap.Programs[0].BytesDown != 128*1024 || snap.Programs[0].SpeedDownBPS <= 0 {
		t.Fatalf("expected program summary traffic aggregation, got %+v", snap.Programs)
	}

	// 4. Filter by route path keyword works.
	filtered := mon.LiveSnapshot(Filter{Query: "WLAN"})
	if len(filtered.Records) != 1 || len(filtered.Events) != 1 {
		t.Fatalf("expected route filter query to match WLAN, got records=%d events=%d", len(filtered.Records), len(filtered.Events))
	}

	// 5. History persistence retains RoutePath and cumulative BytesUp/BytesDown.
	hist, err := mon.HistorySnapshot(7, Filter{Query: "代理"})
	if err != nil {
		t.Fatalf("HistorySnapshot: %v", err)
	}
	if len(hist.Records) != 1 || hist.Records[0].RoutePath != "代理 → WLAN" || hist.Records[0].BytesDown != 128*1024 {
		t.Fatalf("unexpected persisted history record: %+v", hist.Records)
	}

	// 6. Rate meter decays to zero once outside the active window.
	var rm rateMeter
	t0 := time.Unix(1000, 0)
	rm.add(1000, 1024, 4096)
	up1, down1 := rm.rates(t0.Add(500 * time.Millisecond))
	if up1 <= 0 || down1 <= 0 {
		t.Fatalf("expected active rates at +500ms, got up=%.1f down=%.1f", up1, down1)
	}
	up2, down2 := rm.rates(t0.Add(5 * time.Second))
	if up2 != 0 || down2 != 0 {
		t.Fatalf("expected zero decayed rates at +5s, got up=%.1f down=%.1f", up2, down2)
	}

	// 7. Post-flush traffic on a long-lived connection must still persist to daily
	// history without inflating connection Count.
	mon.ObserveTraffic("TCP", dstIP, 443, srcIP, 55001, 0, 256*1024, now.Add(35*time.Second))
	histAfter, err := mon.HistorySnapshot(7, Filter{Query: "proxy.example.invalid"})
	if err != nil {
		t.Fatalf("HistorySnapshot after post-flush traffic: %v", err)
	}
	if len(histAfter.Records) != 1 {
		t.Fatalf("expected 1 record after post-flush traffic, got %d", len(histAfter.Records))
	}
	if histAfter.Records[0].Count != 1 {
		t.Fatalf("expected Count to remain 1 (no double counting), got %d", histAfter.Records[0].Count)
	}
	if histAfter.Records[0].BytesDown != 384*1024 {
		t.Fatalf("expected cumulative BytesDown=384KB after post-flush traffic, got %d", histAfter.Records[0].BytesDown)
	}
}
