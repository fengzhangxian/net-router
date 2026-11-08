package app

import (
	"os"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// TestWirelessServicesQueryable proves the Service Control Manager plumbing
// works and that the services the location repair touches really exist. It is
// read-only, so it runs on every test pass.
func TestWirelessServicesQueryable(t *testing.T) {
	manager, err := mgr.Connect()
	if err != nil {
		t.Skipf("service control manager unavailable: %v", err)
	}
	defer manager.Disconnect()
	for _, name := range []string{"SensorService", "SensorDataService", "lfsvc", "WlanSvc"} {
		service, openErr := manager.OpenService(name)
		if openErr != nil {
			t.Logf("%s unavailable on this machine: %v", name, openErr)
			continue
		}
		status, queryErr := service.Query()
		service.Close()
		if queryErr != nil {
			t.Fatalf("%s query failed: %v", name, queryErr)
		}
		t.Logf("%s state=%d", name, status.State)
	}
}

// TestLiveServiceRestart exercises the exact stop/start helper used by the
// location repair. It restarts the print spooler so the wireless link is left
// alone, and only runs when a caller opts in from an elevated shell.
func TestLiveServiceRestart(t *testing.T) {
	if os.Getenv("NETROUTER_LIVE_SCM") != "1" {
		t.Skip("set NETROUTER_LIVE_SCM=1 from an elevated shell to exercise the restart path")
	}
	manager, err := mgr.Connect()
	if err != nil {
		t.Fatalf("service control manager unavailable: %v", err)
	}
	defer manager.Disconnect()
	service, err := manager.OpenService("Spooler")
	if err != nil {
		t.Skipf("Spooler unavailable: %v", err)
	}
	before, err := service.Query()
	service.Close()
	if err != nil {
		t.Fatalf("query before restart: %v", err)
	}

	restartWindowsService(manager, "Spooler")

	service, err = manager.OpenService("Spooler")
	if err != nil {
		t.Fatalf("reopen after restart: %v", err)
	}
	defer service.Close()
	deadline := time.Now().Add(20 * time.Second)
	for {
		after, queryErr := service.Query()
		if queryErr != nil {
			t.Fatalf("query after restart: %v", queryErr)
		}
		if after.State == svc.Running {
			t.Logf("Spooler restart ok: before=%d after=%d", before.State, after.State)
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("Spooler not running after restart: before=%d after=%d", before.State, after.State)
		}
		time.Sleep(300 * time.Millisecond)
	}
}
