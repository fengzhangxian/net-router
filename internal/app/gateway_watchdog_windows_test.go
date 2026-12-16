//go:build windows

package app

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestGatewayWatchdogDetectsForceKilledProcessAndCleanStop(t *testing.T) {
	origHook := watchdogCrashCleanupHook
	t.Cleanup(func() { watchdogCrashCleanupHook = origHook })

	var cleanInvoked bool
	watchdogCrashCleanupHook = func(dataRoot, reason string) {
		cleanInvoked = true
		if dataRoot != "" {
			_ = os.WriteFile(filepath.Join(dataRoot, "watchdog-triggered.txt"), []byte(reason), 0600)
		}
	}

	// 1. Clean stop path: signaling stopEvent exits immediately without touching crash recovery.
	evName := fmt.Sprintf("Local\\NetRouter-Test-Clean-%d", time.Now().UnixNano())
	ptr, err := windows.UTF16PtrFromString(evName)
	if err != nil {
		t.Fatal(err)
	}
	evt, err := windows.CreateEvent(nil, 1, 0, ptr)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(evt)

	done := make(chan struct{})
	go func() {
		runGatewayCrashWatchdog(os.Getpid(), evName, "")
		close(done)
	}()
	time.Sleep(40 * time.Millisecond)
	if err := windows.SetEvent(evt); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("watchdog did not exit promptly after clean stopEvent signal")
	}
	if cleanInvoked {
		t.Fatal("clean stop must not invoke crash cleanup hook")
	}

	// 2. Crash / force-kill path: start a dummy child process, attach watchdog to it,
	// force-kill it via Process.Kill(), and verify watchdog triggers recovery in <500ms!
	tmpDir := t.TempDir()
	dummy := exec.Command("cmd.exe", "/C", "ping -n 30 127.0.0.1 >nul")
	if err := dummy.Start(); err != nil {
		t.Skipf("cannot start dummy child: %v", err)
	}
	defer func() {
		_ = dummy.Process.Kill()
		_ = dummy.Wait()
	}()

	crashEvName := fmt.Sprintf("Local\\NetRouter-Test-Crash-%d", time.Now().UnixNano())
	cPtr, _ := windows.UTF16PtrFromString(crashEvName)
	cEvt, err := windows.CreateEvent(nil, 1, 0, cPtr)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(cEvt)

	crashDone := make(chan struct{})
	go func() {
		runGatewayCrashWatchdog(dummy.Process.Pid, crashEvName, tmpDir)
		close(crashDone)
	}()
	time.Sleep(40 * time.Millisecond)
	t0 := time.Now()
	if err := dummy.Process.Kill(); err != nil {
		t.Fatalf("kill dummy child: %v", err)
	}
	_ = dummy.Wait()

	select {
	case <-crashDone:
	case <-time.After(2 * time.Second):
		t.Fatal("watchdog did not wake after dummy parent was force-killed")
	}
	if elapsed := time.Since(t0); elapsed > 1*time.Second {
		t.Fatalf("watchdog recovery took too long: %v", elapsed)
	}
	logBytes, err := os.ReadFile(filepath.Join(tmpDir, "watchdog-triggered.txt"))
	if err != nil {
		t.Fatalf("expected watchdog trigger marker in %s: %v", tmpDir, err)
	}
	if !strings.Contains(string(logBytes), "异常退出") {
		t.Fatalf("unexpected watchdog trigger reason: %s", string(logBytes))
	}
}
