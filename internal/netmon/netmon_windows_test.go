//go:build windows

package netmon

import (
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestRecordTrafficFull128SlotsEvictAndFlushNoPanic(t *testing.T) {
	b := &windowsETWBackend{}
	mon := newWithBackend(Config{DataDir: t.TempDir(), MaxLiveEvents: 500, FlushInterval: time.Hour}, b)
	t0 := time.Now()
	src := netip.MustParseAddr("192.0.2.10")
	dst := netip.MustParseAddr("203.0.113.10")
	mon.ObserveProcess(4242, "burst.exe", `C:\Apps\burst.exe`, t0)

	// Fill every single one of the 128 hash slots in b.trafficSlots within one
	// 250ms batch window, registering each flow in Monitor so byte counts can
	// be verified after flush.
	var seenSlot [128]bool
	filled := 0
	var usedPorts []uint16
	for port := uint16(10000); filled < len(b.trafficSlots) && port < 60000; port++ {
		h := uint32(protoTCP) ^ uint32(port) ^ uint32(443)
		a4 := src.As4()
		b4 := dst.As4()
		h ^= uint32(a4[2]^b4[2])<<8 | uint32(a4[3]^b4[3])
		idx := (h ^ (h >> 7) ^ (h >> 14)) & 127
		if seenSlot[idx] {
			continue
		}
		seenSlot[idx] = true
		filled++
		usedPorts = append(usedPorts, port)
		mon.ObserveConnection(4242, "TCP", src, port, dst, 443, t0)
		b.recordTraffic(mon, protoTCP, src, port, dst, 443, 1000, 0, t0)
	}
	if filled != len(b.trafficSlots) {
		t.Fatalf("failed to fill all 128 trafficSlots: got %d", filled)
	}

	// Now send a 129th distinct flow that collides with an occupied slot at
	// t0 + 300ms (>= 250ms flush interval). Previously this panicked with:
	//   runtime error: index out of range [128] with length 128
	collidePort := uint16(61000)
	mon.ObserveConnection(4242, "TCP", src, collidePort, dst, 443, t0.Add(300*time.Millisecond))
	b.recordTraffic(mon, protoTCP, src, collidePort, dst, 443, 1000, 0, t0.Add(300*time.Millisecond))

	snap := mon.LiveSnapshot(Filter{})
	var totalUp uint64
	for _, r := range snap.Records {
		totalUp += r.BytesUp
	}
	wantUp := uint64(len(usedPorts)+1) * 1000
	if totalUp != wantUp {
		t.Fatalf("total BytesUp = %d, want %d (all 129 samples preserved)", totalUp, wantUp)
	}
}

func TestNtPathToDosPathUnicodeLengthChangeNoPanic(t *testing.T) {
	b := &windowsETWBackend{
		deviceMap: []deviceMapping{
			// U+212A (Kelvin sign, 3 UTF-8 bytes) lowercases to "k" (1 byte),
			// which previously caused p[len(dm.ntPrefix):] to panic out of bounds.
			{ntPrefix: `\Device\K`, dosPrefix: "Z:"},
			{ntPrefix: `\Device\HarddiskVolume3`, dosPrefix: "C:"},
		},
	}

	// Shorter byte-length input matching lowercase prefix must not panic.
	if got := b.ntPathToDosPath(`\Device\k`); got != `\Device\k` {
		t.Fatalf("ntPathToDosPath(shorter kelvin match) = %q, want %q", got, `\Device\k`)
	}
	// Input containing U+0130 (2 bytes -> 3 bytes on ToLower) must not panic.
	if got := b.ntPathToDosPath(`\Device\İ\app.exe`); got != `\Device\İ\app.exe` {
		t.Fatalf("ntPathToDosPath(dotted I) = %q, want %q", got, `\Device\İ\app.exe`)
	}
	// Normal ASCII case-insensitive volume prefix mapping still works.
	if got := b.ntPathToDosPath(`\device\harddiskvolume3\Windows\explorer.exe`); got != `C:\Windows\explorer.exe` {
		t.Fatalf("ntPathToDosPath(normal) = %q, want %q", got, `C:\Windows\explorer.exe`)
	}
}

func TestWindowsLiveMonitorOptimizations(t *testing.T) {
	if os.Getenv("NETMON_LIVE_TEST") != "1" {
		t.Skip("set NETMON_LIVE_TEST=1 to run live Windows ETW smoke test")
	}

	dir := t.TempDir()
	mon := New(Config{
		DataDir:         dir,
		RetentionDays:   7,
		MaxLiveEvents:   500,
		EnablePacketSNI: true,
		FlushInterval:   2 * time.Second,
	})
	if err := mon.Start(); err != nil {
		t.Fatalf("Monitor.Start failed: %v", err)
	}
	defer mon.Stop()

	st := mon.Status()
	t.Logf("After Start: PreloadedDNS=%d running=%v err=%q", st.PreloadedDNS, st.Running, st.Error)

	// Spawn a short-lived curl.exe process to verify Kernel-Process resolves its
	// real executable name + DOS path instead of falling back to "PID:xxxx".
	cmd := exec.Command("curl.exe", "-s", "-o", "NUL", "--max-time", "4", "https://www.baidu.com")
	if err := cmd.Run(); err != nil {
		t.Logf("curl.exe exited with %v (continuing)", err)
	}
	// Give ETW buffer flush timer (~1s) time to deliver events.
	time.Sleep(2500 * time.Millisecond)

	snap := mon.LiveSnapshot(Filter{})
	t.Logf("Counters: knet=%d dns=%d pkt=%d sni=%d live=%d unique=%d",
		snap.Status.KernelNetEvents, snap.Status.DNSEvents, snap.Status.PacketEvents,
		snap.Status.SNIHits, len(snap.Events), len(snap.Records))
	foundCurl := false
	for _, ev := range snap.Events {
		if strings.EqualFold(ev.Process, "curl.exe") && strings.Contains(strings.ToLower(ev.Domain), "baidu.com") {
			foundCurl = true
			t.Logf("Matched short-lived process: proc=%s path=%s domain=%s ip=%s:%d src=%s",
				ev.Process, ev.ProcessPath, ev.Domain, ev.DstIP, ev.DstPort, ev.DomainSource)
		}
	}
	if !foundCurl {
		for _, ev := range snap.Events {
			t.Logf("  ev: proc=%s path=%s domain=%s ip=%s:%d src=%s", ev.Process, ev.ProcessPath, ev.Domain, ev.DstIP, ev.DstPort, ev.DomainSource)
		}
		t.Fatalf("did not find curl.exe -> baidu.com in live snapshot")
	}

	hist, err := mon.HistorySnapshot(7, Filter{Query: "baidu.com"})
	if err != nil {
		t.Fatalf("HistorySnapshot: %v", err)
	}
	if len(hist.Records) == 0 {
		t.Fatalf("expected persisted history record for baidu.com")
	}
}
