//go:build windows

package netmon

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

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
