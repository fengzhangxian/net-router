//go:build windows

package app

import (
	"fmt"
	"net-router/internal/gateway"
	"net-router/internal/logging"
	"net-router/internal/netmon"
	"net-router/internal/network"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	gatewayRunOnceRegPath = `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`
	gatewayRunOnceValName = "NetRouterGatewayRecovery"
)

type gatewayWatchdogHandle struct {
	stopEvent windows.Handle
	eventName string
	cmd       *exec.Cmd
	done      chan struct{}
}

var (
	gatewayWatchdogsMu       sync.Mutex
	gatewayWatchdogs         = make(map[string]*gatewayWatchdogHandle)
	watchdogSeq              atomic.Uint64
	watchdogCrashCleanupHook = restoreNetworkAfterGatewayCrash
)

// startGatewayCrashWatchdog spawns an invisible elevated helper child process
// blocked on WaitForMultipleObjects(parentHandle, stopEvent). If the main
// Net Router process crashes or is force-killed (Task Manager / taskkill /F),
// Windows signals parentHandle immediately and the watchdog restores NRPT,
// Windows DNS cache, IPv6 egress guard, and IPv4 forwarding guard in <50ms.
func startGatewayCrashWatchdog(dataRoot string) {
	if testing.Testing() || !isElevated() {
		return
	}
	key := gatewayRuntimeKey(dataRoot)
	exe, err := os.Executable()
	if err != nil || strings.TrimSpace(exe) == "" {
		return
	}

	gatewayWatchdogsMu.Lock()
	defer gatewayWatchdogsMu.Unlock()
	if existing := gatewayWatchdogs[key]; existing != nil {
		return
	}

	// Register RunOnce reboot guard for sudden BSOD / power-loss recovery.
	installGatewayRunOnceRecovery(exe, dataRoot)

	eventName := fmt.Sprintf("Local\\NetRouter-GW-Stop-%d-%d", os.Getpid(), watchdogSeq.Add(1))
	namePtr, err := windows.UTF16PtrFromString(eventName)
	if err != nil {
		return
	}
	evt, err := windows.CreateEvent(nil, 1, 0, namePtr)
	if err != nil {
		return
	}

	cmd := exec.Command(exe,
		"--gateway-watchdog",
		"--parent-pid", strconv.Itoa(os.Getpid()),
		"--stop-event", eventName,
		"--data-dir", dataRoot,
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW | windows.DETACHED_PROCESS,
	}
	if err := cmd.Start(); err != nil {
		_ = windows.CloseHandle(evt)
		logging.AppendRuntimeLog(dataRoot, "[透明网关看门狗] 启动失败："+err.Error())
		return
	}
	done := make(chan struct{})
	h := &gatewayWatchdogHandle{
		stopEvent: evt,
		eventName: eventName,
		cmd:       cmd,
		done:      done,
	}
	gatewayWatchdogs[key] = h
	go func() {
		_ = cmd.Wait()
		close(done)
		gatewayWatchdogsMu.Lock()
		if gatewayWatchdogs[key] == h {
			delete(gatewayWatchdogs, key)
		}
		gatewayWatchdogsMu.Unlock()
	}()
}

// stopGatewayCrashWatchdog signals the watchdog to exit cleanly without
// interfering with normal teardown, and removes the RunOnce reboot entry.
func stopGatewayCrashWatchdog(dataRoot string) {
	if !testing.Testing() {
		clearGatewayRunOnceRecovery()
	}
	key := gatewayRuntimeKey(dataRoot)
	gatewayWatchdogsMu.Lock()
	h := gatewayWatchdogs[key]
	delete(gatewayWatchdogs, key)
	gatewayWatchdogsMu.Unlock()
	if h == nil {
		return
	}
	if h.stopEvent != 0 {
		_ = windows.SetEvent(h.stopEvent)
		// Wait up to 500ms for child exit so a slow-starting child never misses stopEvent.
		if h.done != nil {
			timer := time.NewTimer(500 * time.Millisecond)
			select {
			case <-h.done:
			case <-timer.C:
			}
			timer.Stop()
		} else {
			time.Sleep(30 * time.Millisecond)
		}
		_ = windows.CloseHandle(h.stopEvent)
	}
}

// runGatewayCrashWatchdog is the entry point for the hidden --gateway-watchdog
// helper process. It consumes ~0% CPU waiting on kernel handles and executes
// full network restoration if the parent exits unexpectedly.
func runGatewayCrashWatchdog(parentPID int, stopEventName, dataRoot string) {
	if parentPID <= 0 {
		return
	}
	var stopEvt windows.Handle
	wantStopEvt := strings.TrimSpace(stopEventName) != ""
	if wantStopEvt {
		if ptr, err := windows.UTF16PtrFromString(stopEventName); err == nil {
			if h, err := windows.OpenEvent(windows.SYNCHRONIZE, false, ptr); err == nil {
				stopEvt = h
				defer windows.CloseHandle(stopEvt)
			}
		}
	}

	parentHandle, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(parentPID))
	if err != nil {
		// Parent already exited before watchdog attached: check if it was a clean stop.
		if stopEvt != 0 {
			if res, _ := windows.WaitForSingleObject(stopEvt, 0); res == windows.WAIT_OBJECT_0 {
				return
			}
		}
		if strings.TrimSpace(dataRoot) != "" {
			if guard, acquired, _ := acquireInstanceGuard(dataRoot); !acquired {
				return
			} else if guard != nil {
				defer guard.Close()
			}
		}
		watchdogCrashCleanupHook(dataRoot, fmt.Sprintf("主进程(PID=%d)已提前退出", parentPID))
		return
	}
	defer windows.CloseHandle(parentHandle)

	if wantStopEvt && stopEvt == 0 {
		// Parent created a named stopEvent and already closed it before we opened it.
		// If parent is still alive, that means parent explicitly stopped the watchdog cleanly.
		if res, _ := windows.WaitForSingleObject(parentHandle, 0); res == uint32(windows.WAIT_TIMEOUT) {
			return
		}
		if strings.TrimSpace(dataRoot) != "" {
			if guard, acquired, _ := acquireInstanceGuard(dataRoot); !acquired {
				return
			} else if guard != nil {
				defer guard.Close()
			}
		}
		watchdogCrashCleanupHook(dataRoot, fmt.Sprintf("检测到主进程(PID=%d)异常退出", parentPID))
		return
	}

	if stopEvt != 0 {
		handles := []windows.Handle{parentHandle, stopEvt}
		res, wErr := windows.WaitForMultipleObjects(handles, false, windows.INFINITE)
		if wErr != nil || res == windows.WAIT_OBJECT_0+1 {
			// Clean shutdown signaled by parent.
			return
		}
		// Give parent 50ms grace in case stopEvent was signaled right before process exit.
		if sRes, _ := windows.WaitForSingleObject(stopEvt, 50); sRes == windows.WAIT_OBJECT_0 {
			return
		}
	} else {
		_, _ = windows.WaitForSingleObject(parentHandle, windows.INFINITE)
	}

	// Guard against wiping a newly relaunched Net Router instance's live NRPT.
	if strings.TrimSpace(dataRoot) != "" {
		if guard, acquired, _ := acquireInstanceGuard(dataRoot); !acquired {
			return
		} else if guard != nil {
			defer guard.Close()
		}
	}
	watchdogCrashCleanupHook(dataRoot, fmt.Sprintf("检测到主进程(PID=%d)异常退出", parentPID))
}

// restoreNetworkAfterGatewayCrash removes persistent NRPT policy, flushes
// Windows DNS cache, and restores IPv6 & IPv4 forwarding guards if present.
func restoreNetworkAfterGatewayCrash(dataRoot, reason string) {
	var errs []string
	netmon.StopOrphanSession()
	if err := gateway.CleanupNRPT(); err != nil {
		errs = append(errs, "NRPT:"+err.Error())
	}
	if strings.TrimSpace(dataRoot) != "" {
		if _, err := os.Stat(filepath.Join(dataRoot, ipv6EgressGuardFileName)); err == nil {
			if rErr := reconcileIPv6EgressGuard(dataRoot, false, nil, platformIPv6EgressOps()); rErr != nil {
				errs = append(errs, "IPv6:"+rErr.Error())
			}
		}
		if _, err := os.Stat(filepath.Join(dataRoot, forwardingGuardFileName)); err == nil {
			if rErr := reconcileForwardingGuard(dataRoot, false, network.Adapter{}, physicalForwarding); rErr != nil {
				errs = append(errs, "Forwarding:"+rErr.Error())
			}
		}
	}
	clearGatewayRunOnceRecovery()
	if strings.TrimSpace(dataRoot) != "" {
		if len(errs) == 0 {
			logging.AppendRuntimeLog(dataRoot, "[透明网关看门狗] "+reason+"，已自动清理 NRPT 并还原系统网络状态")
		} else {
			logging.AppendRuntimeLog(dataRoot, "[透明网关看门狗] "+reason+"，已执行应急清理（部分告警："+strings.Join(errs, "；")+"）")
		}
	}
}

func installGatewayRunOnceRecovery(exePath, dataRoot string) {
	key, _, err := registry.CreateKey(registry.LOCAL_MACHINE, gatewayRunOnceRegPath, registry.SET_VALUE)
	if err != nil {
		return
	}
	defer key.Close()
	cleanDataRoot := strings.TrimRight(filepath.Clean(strings.TrimSpace(dataRoot)), `\/`)
	cmdLine := fmt.Sprintf(`"%s" --cleanup-gateway --data-dir "%s"`, exePath, cleanDataRoot)
	_ = key.SetStringValue(gatewayRunOnceValName, cmdLine)
}

func clearGatewayRunOnceRecovery() {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, gatewayRunOnceRegPath, registry.SET_VALUE)
	if err != nil {
		return
	}
	defer key.Close()
	_ = key.DeleteValue(gatewayRunOnceValName)
}
