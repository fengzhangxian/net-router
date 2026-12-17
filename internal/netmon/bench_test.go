package netmon

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

func BenchmarkNetMonObserveDNSWith4000Flows(b *testing.B) {
	mon := newWithBackend(Config{DataDir: b.TempDir(), MaxLiveEvents: 2000, FlushInterval: time.Hour}, &fakeBackend{supported: true})
	now := time.Now()
	src := netip.MustParseAddr("192.0.2.10")
	for i := 0; i < 4000; i++ {
		dst := netip.AddrFrom4([4]byte{203, 0, byte(i / 250), byte(i % 250 + 1)})
		mon.ObserveProcess(uint32(1000+i%50), fmt.Sprintf("app%d.exe", i%50), `C:\Apps\app.exe`, now)
		mon.ObserveConnection(uint32(1000+i%50), "TCP", src, uint16(10000+i), dst, 443, now)
	}
	ips := []netip.Addr{netip.MustParseAddr("198.51.100.77"), netip.MustParseAddr("198.51.100.78")}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		mon.ObserveDNS(1001, "api.example.com", ips, SourceDNSETW, now)
	}
}

func BenchmarkNetMonObserveConnectionHotRing(b *testing.B) {
	mon := newWithBackend(Config{DataDir: b.TempDir(), MaxLiveEvents: 2000, FlushInterval: time.Hour}, &fakeBackend{supported: true})
	now := time.Now()
	src := netip.MustParseAddr("192.0.2.10")
	dst := netip.MustParseAddr("203.0.113.10")
	mon.ObserveProcess(1001, "chrome.exe", `C:\Apps\chrome.exe`, now)
	mon.ObserveDNS(1001, "api.example.com", []netip.Addr{dst}, SourceDNSETW, now)
	// Fill ring buffer to capacity (2000) so steady-state eviction cost is measured.
	for i := 0; i < 2000; i++ {
		mon.ObserveConnection(1001, "TCP", src, uint16(10000+i), dst, 443, now)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		mon.ObserveConnection(1001, "TCP", src, uint16(20000+(i%40000)), dst, 443, now)
	}
}

func BenchmarkNetMonLiveSnapshot2000Events(b *testing.B) {
	mon := newWithBackend(Config{DataDir: b.TempDir(), MaxLiveEvents: 2000, FlushInterval: time.Hour}, &fakeBackend{supported: true})
	now := time.Now()
	src := netip.MustParseAddr("192.0.2.10")
	for i := 0; i < 2000; i++ {
		pid := uint32(1000 + i%30)
		dst := netip.AddrFrom4([4]byte{203, 0, byte(i / 250), byte(i % 250 + 1)})
		mon.ObserveProcess(pid, fmt.Sprintf("app%d.exe", i%30), `C:\Apps\app.exe`, now)
		if i%2 == 0 {
			mon.ObserveDNS(pid, fmt.Sprintf("svc%d.example.com", i%120), []netip.Addr{dst}, SourceDNSETW, now)
		}
		mon.ObserveConnection(pid, "TCP", src, uint16(10000+i), dst, 443, now)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		snap := mon.LiveSnapshot(Filter{Query: "example"})
		if len(snap.Events) == 0 {
			b.Fatal("empty")
		}
	}
}

func BenchmarkNetMonHistoryFlush1000Records(b *testing.B) {
	dir := b.TempDir()
	store := NewHistoryStore(dir)
	now := time.Now()
	day := now.Format(dateLayout)
	seed := make([]AggregatedRecord, 1000)
	for i := range seed {
		seed[i] = AggregatedRecord{
			Process:      fmt.Sprintf("app%d.exe", i%30),
			ProcessPath:  `C:\Apps\app.exe`,
			Protocol:     "TCP",
			Domain:       fmt.Sprintf("svc%d.example.com", i),
			DstIP:        fmt.Sprintf("203.0.%d.%d", i/250, i%250+1),
			DstPort:      443,
			DomainSource: SourceSNI,
			Count:        3,
			FirstSeen:    now,
			LastSeen:     now,
		}
	}
	if err := store.MergeDay(day, seed); err != nil {
		b.Fatal(err)
	}
	delta := []AggregatedRecord{{
		Process: "app1.exe", ProcessPath: `C:\Apps\app.exe`, Protocol: "TCP",
		Domain: "svc1.example.com", DstIP: "203.0.0.2", DstPort: 443,
		DomainSource: SourceSNI, Count: 1, FirstSeen: now, LastSeen: now,
	}}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := store.MergeDay(day, delta); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkNetMonParsersHotPath(b *testing.B) {
	ch := buildTestTLSClientHello("api.github.com")
	httpReq := []byte("GET /v1/repos HTTP/1.1\r\nHost: api.github.com:80\r\nUser-Agent: test\r\nAccept: */*\r\n\r\n")
	dnsResp := buildTestDNSResponse("svc.example.net", [4]byte{203, 0, 113, 10})
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if parseTLSSNI(ch) == "" || parseHTTPHost(httpReq) == "" {
			b.Fatal("parse failed")
		}
		d, ips := parseDNSResponse(dnsResp)
		if d == "" || len(ips) == 0 {
			b.Fatal("dns parse failed")
		}
	}
}

func BenchmarkNetMonLiveSnapshotCold2000Events(b *testing.B) {
	mon := newWithBackend(Config{DataDir: b.TempDir(), MaxLiveEvents: 2000, FlushInterval: time.Hour}, &fakeBackend{supported: true})
	now := time.Now()
	src := netip.MustParseAddr("192.0.2.10")
	for i := 0; i < 2000; i++ {
		pid := uint32(1000 + i%30)
		dst := netip.AddrFrom4([4]byte{203, 0, byte(i / 250), byte(i%250 + 1)})
		mon.ObserveProcess(pid, fmt.Sprintf("app%d.exe", i%30), `C:\Apps\app.exe`, now)
		if i%2 == 0 {
			mon.ObserveDNS(pid, fmt.Sprintf("svc%d.example.com", i%120), []netip.Addr{dst}, SourceDNSETW, now)
		}
		mon.ObserveConnection(pid, "TCP", src, uint16(10000+i), dst, 443, now)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		mon.rev.Add(1)
		snap := mon.LiveSnapshot(Filter{Query: "example"})
		if len(snap.Events) == 0 {
			b.Fatal("empty")
		}
	}
}

func BenchmarkNetMonHistoryLoad7DaysCached(b *testing.B) {
	dir := b.TempDir()
	store := NewHistoryStore(dir)
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.Local)
	for d := 0; d < 7; d++ {
		day := now.AddDate(0, 0, -d).Format(dateLayout)
		recs := make([]AggregatedRecord, 200)
		for i := range recs {
			recs[i] = AggregatedRecord{
				Process:      fmt.Sprintf("app%d.exe", i%20),
				ProcessPath:  `C:\Apps\app.exe`,
				Protocol:     "TCP",
				Domain:       fmt.Sprintf("svc%d.example.com", i),
				DstIP:        fmt.Sprintf("203.0.%d.%d", d, i%250+1),
				DstPort:      443,
				DomainSource: SourceSNI,
				Count:        2,
				FirstSeen:    now,
				LastSeen:     now,
			}
		}
		if err := store.MergeDay(day, recs); err != nil {
			b.Fatal(err)
		}
	}
	// Warm per-day caches once.
	if snap, err := store.Load(now, 7, Filter{}); err != nil || len(snap.Records) == 0 {
		b.Fatalf("warm load: %v", err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		snap, err := store.Load(now, 7, Filter{Query: "example"})
		if err != nil || len(snap.Records) == 0 {
			b.Fatalf("load: %v", err)
		}
	}
}

func BenchmarkNetMonObserveTrafficBatch(b *testing.B) {
	mon := newWithBackend(Config{DataDir: b.TempDir(), MaxLiveEvents: 2000, FlushInterval: time.Hour}, &fakeBackend{supported: true})
	now := time.Now()
	src := netip.MustParseAddr("198.19.254.1")
	samples := make([]TrafficSample, 32)
	for i := range samples {
		dst := netip.AddrFrom4([4]byte{203, 0, 113, byte(i + 1)})
		mon.ObserveProcess(uint32(2000+i), "downloader.exe", `C:\Apps\downloader.exe`, now)
		mon.ObserveConnection(uint32(2000+i), "TCP", src, uint16(40000+i), dst, 443, now)
		samples[i] = TrafficSample{Proto: protoTCP, AddrA: dst, PortA: 443, AddrB: src, PortB: uint16(40000 + i), RX: 65536}
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		mon.ObserveTrafficBatch(samples, now)
	}
}
