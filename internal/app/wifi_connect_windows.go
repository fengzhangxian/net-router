package app

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"net-router/internal/network"
)

// ErrDesktopLocationRequired is returned when Windows blocks the network
// shell from touching wireless information because desktop applications are
// not allowed to use the location service.
var ErrDesktopLocationRequired = errors.New("系统未允许桌面程序访问位置信息，无法连接无线网络")

const (
	desktopLocationConsentKey  = `SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location`
	desktopLocationPolicyKey   = `SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors`
	desktopLocationUserKeyName = `NonPackaged`
	locationServiceConfigKey   = `SYSTEM\CurrentControlSet\Services\lfsvc\Service\Configuration`
)

// desktopLocationAccessEnabled reports whether desktop applications may read
// wireless information. Windows evaluates the per-user consent store first and
// falls back to the machine-wide value, so both have to allow access. The
// location service itself has a separate switch that only takes effect after
// a restart, and while it is off every wireless API call is refused.
func desktopLocationAccessEnabled() bool {
	if !locationServiceEnabled() {
		return false
	}
	if !locationConsentEnabled() {
		return false
	}
	return true
}

// locationConsentEnabled reports whether the consent store allows desktop
// applications to use the location service. The per-user value wins over the
// machine-wide one, and a "Deny" on either side blocks the wireless stack.
func locationConsentEnabled() bool {
	if value, ok := readLocationConsent(registry.CURRENT_USER, desktopLocationConsentKey); ok {
		return strings.EqualFold(strings.TrimSpace(value), "Allow")
	}
	if value, ok := readLocationConsent(registry.LOCAL_MACHINE, desktopLocationConsentKey); ok {
		return strings.EqualFold(strings.TrimSpace(value), "Allow")
	}
	return false
}

// locationServiceEnabled reports the master switch of the Windows location
// service. A value of zero means the service is switched off, which blocks
// wireless scanning and joining even for elevated processes.
func locationServiceEnabled() bool {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, locationServiceConfigKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer key.Close()
	value, _, err := key.GetIntegerValue("Status")
	if err != nil {
		return false
	}
	return value != 0
}

func readLocationConsent(root registry.Key, path string) (string, bool) {
	key, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if err != nil {
		return "", false
	}
	defer key.Close()
	value, _, err := key.GetStringValue("Value")
	if err != nil {
		return "", false
	}
	return value, true
}

// enableDesktopLocationAccess lets desktop applications use the location
// service, which the wireless stack requires before it may join a profile.
// The per-user consent store wins over the machine-wide one, so both are
// updated. The machine policy is only relaxed when it actually disables the
// location service; an explicit company policy is otherwise left untouched.
func enableDesktopLocationAccess() error {
	if !isElevated() {
		return ErrElevationRequired
	}
	if err := enableLocationService(); err != nil {
		return err
	}
	if err := writeLocationConsent(registry.CURRENT_USER, desktopLocationConsentKey, desktopLocationUserKeyName); err != nil {
		return err
	}
	if err := writeLocationConsent(registry.LOCAL_MACHINE, desktopLocationConsentKey, desktopLocationUserKeyName); err != nil {
		return err
	}
	if err := relaxLocationPolicy(); err != nil {
		return err
	}
	restartWirelessService()
	return nil
}

// enableLocationService turns on the master switch of the Windows location
// service. Windows only picks this up on the next boot, so the caller
// reports that a restart is needed.
func enableLocationService() error {
	key, _, err := registry.CreateKey(registry.LOCAL_MACHINE, locationServiceConfigKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("开启位置服务失败：%w", err)
	}
	defer key.Close()
	if err = key.SetDWordValue("Status", 1); err != nil {
		return fmt.Errorf("开启位置服务失败：%w", err)
	}
	return nil
}

func writeLocationConsent(root registry.Key, basePath, child string) error {
	path := basePath
	if child != "" {
		path = basePath + `\` + child
	}
	key, _, err := registry.CreateKey(root, path, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("写入位置权限失败：%w", err)
	}
	defer key.Close()
	if err = key.SetStringValue("Value", "Allow"); err != nil {
		return fmt.Errorf("写入位置权限失败：%w", err)
	}
	return nil
}

// relaxLocationPolicy turns off the machine policy entries that block the
// wireless stack from enumerating or joining networks.
func relaxLocationPolicy() error {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, desktopLocationPolicyKey, registry.SET_VALUE)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("读取位置服务策略失败：%w", err)
	}
	defer key.Close()
	for _, name := range []string{"DisableLocation", "DisableLocationScripting", "DisableWindowsLocationProvider"} {
		value, _, readErr := key.GetIntegerValue(name)
		if readErr != nil || value == 0 {
			continue
		}
		if err = key.SetDWordValue(name, 0); err != nil {
			return fmt.Errorf("解除位置服务策略失败：%w", err)
		}
	}
	return nil
}

// restartWirelessService restarts the services behind the wireless stack so a
// freshly granted permission takes effect without a reboot. It uses the
// Service Control Manager API directly and therefore needs no Windows
// PowerShell 5.1.
func restartWirelessService() {
	manager, err := mgr.Connect()
	if err != nil {
		time.Sleep(2 * time.Second)
		return
	}
	defer manager.Disconnect()
	for _, name := range []string{"SensorService", "SensorDataService", "lfsvc", "WlanSvc"} {
		restartWindowsService(manager, name)
	}
	time.Sleep(2 * time.Second)
}

func restartWindowsService(manager *mgr.Mgr, name string) {
	service, err := manager.OpenService(name)
	if err != nil {
		return
	}
	defer service.Close()
	status, err := service.Query()
	if err != nil {
		return
	}
	if status.State != svc.Running {
		if err = service.Start(); err == nil {
			waitForServiceState(service, svc.Running, 15*time.Second)
		}
		return
	}
	if _, err = service.Control(svc.Stop); err != nil {
		return
	}
	waitForServiceState(service, svc.Stopped, 15*time.Second)
	if err = service.Start(); err == nil {
		waitForServiceState(service, svc.Running, 15*time.Second)
	}
}

func waitForServiceState(service *mgr.Service, want svc.State, timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		status, err := service.Query()
		if err != nil || status.State == want {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// connectWifiProfile asks Windows to join a saved wireless profile. The
// network shell is tried first because it understands profile keys and
// roaming; the native wireless API is the fallback for machines where the
// location service is disabled by policy.
func connectWifiProfile(ssid string, interfaceGUID string) error {
	ssid = strings.TrimSpace(ssid)
	if ssid == "" {
		return nil
	}
	if !isElevated() {
		return ErrElevationRequired
	}
	command := exec.Command("netsh.exe", "wlan", "connect", "name="+ssid)
	command.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW,
	}
	output, err := command.CombinedOutput()
	if err != nil {
		message := strings.TrimSpace(decodeWindowsConsoleText(output))
		if message == "" {
			message = err.Error()
		}
		if strings.Contains(message, "location permission") || strings.Contains(message, "位置权限") ||
			strings.Contains(message, "Access is denied") || strings.Contains(message, "拒绝访问") {
			if apiErr := wlanConnectProfile(interfaceGUID, ssid); apiErr == nil {
				return nil
			} else {
				return fmt.Errorf("%w；原生无线接口连接失败：%v", ErrDesktopLocationRequired, apiErr)
			}
		}
		return fmt.Errorf("连接无线网络 %s 失败：%s", ssid, message)
	}
	return nil
}

// wifiLocationUsable probes whether the operating system lets the network
// shell read wireless information. The registry alone is not conclusive, so
// the check asks Windows directly. This is the exact condition that blocks
// joining a saved profile on machines where the location service is off.
func wifiLocationUsable() bool {
	command := exec.Command("netsh.exe", "wlan", "show", "networks")
	command.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW,
	}
	output, err := command.CombinedOutput()
	if err != nil {
		return false
	}
	message := decodeWindowsConsoleText(output)
	return !strings.Contains(message, "location permission") &&
		!strings.Contains(message, "位置权限") &&
		!strings.Contains(message, "Access is denied") &&
		!strings.Contains(message, "拒绝访问")
}

// waitForWifiAdapter waits until the wireless adapter reports an active link.
func waitForWifiAdapter(adapterID string, timeout time.Duration) bool {
	if strings.TrimSpace(adapterID) == "" {
		return false
	}
	deadline := time.Now().Add(timeout)
	for {
		snapshot, err := (network.WindowsNetwork{}).Snapshot()
		if err == nil {
			if adapter, adapterErr := snapshot.Adapter(adapterID); adapterErr == nil && adapter.Up {
				return true
			}
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(time.Second)
	}
}
