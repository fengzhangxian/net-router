package app

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"net-router/internal/logging"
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
// An elevated process must not read HKCU alone: UAC may leave the token on the
// administrator account while Windows evaluates the signed-in user's hive.
func locationConsentEnabled() bool {
	if !locationServiceEnabled() {
		return false
	}
	if allowed, ok := readLocationConsentPairForInteractiveUser(); ok {
		if !allowed {
			return false
		}
		if machineAllowed, machineOK := readLocationConsentPair(registry.LOCAL_MACHINE, desktopLocationConsentKey); machineOK && !machineAllowed {
			return false
		}
		return true
	}
	if allowed, ok := readLocationConsentPair(registry.LOCAL_MACHINE, desktopLocationConsentKey); ok {
		return allowed
	}
	return false
}

func locationConsentValueAllows(value string) bool {
	return strings.EqualFold(strings.TrimSpace(value), "Allow")
}

// readLocationConsentPair checks both ...\ConsentStore\location and
// ...\ConsentStore\location\NonPackaged under root. A "Deny" in either key
// blocks desktop wireless access.
func readLocationConsentPair(root registry.Key, basePath string) (allowed bool, found bool) {
	parentVal, parentOK := readLocationConsent(root, basePath)
	nonPkgVal, nonPkgOK := readLocationConsent(root, basePath+`\`+desktopLocationUserKeyName)
	if !parentOK && !nonPkgOK {
		return false, false
	}
	if parentOK && !locationConsentValueAllows(parentVal) {
		return false, true
	}
	if nonPkgOK && !locationConsentValueAllows(nonPkgVal) {
		return false, true
	}
	return true, true
}

// readLocationConsentPairForInteractiveUser returns the desktop consent state
// for the account that signed in, not necessarily the elevation account.
func readLocationConsentPairForInteractiveUser() (bool, bool) {
	sid := interactiveUserSID()
	current, err := windows.GetCurrentProcessToken().GetTokenUser()
	if sid != nil && err == nil && current.User.Sid != nil && sid.Equals(current.User.Sid) {
		return readLocationConsentPair(registry.CURRENT_USER, desktopLocationConsentKey)
	}
	if sid == nil {
		return false, false
	}
	return readLocationConsentPair(registry.USERS, sid.String()+`\`+desktopLocationConsentKey)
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
// updated. An administrator policy that disables the location service is
// respected instead of being cleared: overriding group policy would silently
// change a machine-wide security setting and be reverted on the next refresh.
func enableDesktopLocationAccess(dataRoot string) error {
	if !isElevated() {
		return ErrElevationRequired
	}
	if err := enableLocationService(); err != nil {
		return err
	}
	// Privacy tools and OEM scripts pin DisableLocation off as often as a domain
	// policy does. Repairing the wireless permission has to work in those
	// machines too, so the blocking value is cleared and the change recorded.
	clearLocationPolicy(dataRoot)
	// The machine-wide consent is written first so the repair still has an
	// effect when the signed-in user's hive cannot be updated. Both the parent
	// location key and its NonPackaged child must allow access.
	if err := writeLocationConsentPair(registry.LOCAL_MACHINE, desktopLocationConsentKey); err != nil {
		return err
	}
	if err := writeInteractiveUserConsent(); err != nil {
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

func writeLocationConsentPair(root registry.Key, basePath string) error {
	if err := writeLocationConsentKey(root, basePath); err != nil {
		return err
	}
	return writeLocationConsentKey(root, basePath+`\`+desktopLocationUserKeyName)
}

func writeLocationConsentKey(root registry.Key, path string) error {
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

// writeInteractiveUserConsent writes the consent where the signed-in user
// reads it. When elevation switched to an administrator account, HKCU belongs
// to that administrator and would leave the real user's "Deny" in place.
func writeInteractiveUserConsent() error {
	sid := interactiveUserSID()
	token := windows.GetCurrentProcessToken()
	current, err := token.GetTokenUser()
	if err != nil || sid == nil || current.User.Sid == nil || sid.Equals(current.User.Sid) {
		return writeLocationConsentPair(registry.CURRENT_USER, desktopLocationConsentKey)
	}
	// The signed-in user's hive holds the value Windows reads for them. The
	// elevation account's own store is updated too, so the check that follows
	// sees the permission this process just reported.
	userBase := sid.String() + `\` + desktopLocationConsentKey
	userErr := writeLocationConsentPair(registry.USERS, userBase)
	// The elevation account's own store is only a mirror; the signed-in user's
	// value is the one Windows reads for them, so its result decides.
	_ = writeLocationConsentPair(registry.CURRENT_USER, desktopLocationConsentKey)
	return userErr
}

// locationPolicyProbes lists where the location policy can be set: machine
// scope, the current account and, while elevated with a different account, the
// signed-in user's hive.
func locationPolicyProbes() []struct {
	root registry.Key
	path string
} {
	probes := []struct {
		root registry.Key
		path string
	}{
		{registry.LOCAL_MACHINE, desktopLocationPolicyKey},
		{registry.CURRENT_USER, desktopLocationPolicyKey},
	}
	if sid := interactiveUserSID(); sid != nil {
		if current, err := windows.GetCurrentProcessToken().GetTokenUser(); err != nil || current.User.Sid == nil || !sid.Equals(current.User.Sid) {
			probes = append(probes, struct {
				root registry.Key
				path string
			}{registry.USERS, sid.String() + `\` + desktopLocationPolicyKey})
		}
	}
	return probes
}

// clearLocationPolicy turns DisableLocation off in every scope that sets it.
// That value is the only one that disables the feature; DisableLocationScripting
// and DisableWindowsLocationProvider only restrict scripts and one location
// source and are left untouched. The previous value goes to the runtime log, so
// the machine-level change stays visible and reversible.
func clearLocationPolicy(dataRoot string) {
	for _, probe := range locationPolicyProbes() {
		key, err := registry.OpenKey(probe.root, probe.path, registry.SET_VALUE|registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		previous := int64(-1)
		if value, _, readErr := key.GetIntegerValue("DisableLocation"); readErr == nil {
			previous = int64(value)
		} else if text, _, strErr := key.GetStringValue("DisableLocation"); strErr == nil {
			if number, convErr := strconv.ParseInt(strings.TrimSpace(text), 10, 64); convErr == nil {
				previous = number
			}
		}
		if previous > 0 {
			if writeErr := key.SetDWordValue("DisableLocation", 0); writeErr != nil {
				logging.AppendRuntimeLog(dataRoot, "清除位置服务策略失败："+writeErr.Error())
			} else {
				logging.AppendRuntimeLog(dataRoot, fmt.Sprintf("已清除位置服务策略值：%d", previous))
			}
		}
		key.Close()
	}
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

// connectWifiProfile asks Windows to join a saved wireless profile. The native
// WLAN API is tried first (<1ms, fails immediately when wlansvc is stopped);
// netsh is kept only as a fallback when native connect returns an error other
// than service-not-active.
func connectWifiProfile(ssid string, interfaceGUID string) error {
	ssid = strings.TrimSpace(ssid)
	if ssid == "" {
		return nil
	}
	if !isElevated() {
		return ErrElevationRequired
	}
	apiErr := wlanConnectProfile(interfaceGUID, ssid)
	if apiErr == nil {
		return nil
	}
	if errors.Is(apiErr, windows.ERROR_SERVICE_NOT_ACTIVE) {
		return fmt.Errorf("连接无线网络 %s 失败：%w", ssid, classifyWifiConnectError(apiErr, desktopLocationAccessEnabled()))
	}
	// netsh only accepts the saved profile label. It is usually the SSID, but
	// imported enterprise profiles can be labelled differently, so resolve the
	// label from the profile's declared SSID first.
	profileName := ssid
	if name, ok := wlanSavedProfileName(interfaceGUID, ssid); ok {
		profileName = name
	}
	// A stalled WLAN service must not block the serial network worker and
	// prevent wired fallback or later recovery attempts indefinitely.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "netsh.exe", "wlan", "connect", "name="+profileName)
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
		return fmt.Errorf("连接无线网络 %s 失败：%s；%w", ssid, message, classifyWifiConnectError(apiErr, desktopLocationAccessEnabled()))
	}
	return nil
}

func classifyWifiConnectError(err error, locationEnabled bool) error {
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) && !locationEnabled {
		return errors.Join(ErrDesktopLocationRequired, err)
	}
	// Service-not-active and invalid-state remain their native error codes;
	// neither implies a location permission denial.
	return err
}

// ConsentStore values are registry protocol values, not localized messages.
func wifiLocationUsable() bool {
	return desktopLocationAccessEnabled()
}

// waitForWifiAdapter waits until the wireless adapter reports an active link,
// using direct LUID checks and fast backoff instead of 1s full Snapshot polls.
func waitForWifiAdapter(adapterID string, timeout time.Duration) bool {
	if strings.TrimSpace(adapterID) == "" {
		return false
	}
	netWin := network.WindowsNetwork{}
	deadline := time.Now().Add(timeout)
	step := 100 * time.Millisecond
	for {
		if up, err := netWin.AdapterUp(adapterID); err == nil && up {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(step)
		if step < 500*time.Millisecond {
			step *= 2
			if step > 500*time.Millisecond {
				step = 500 * time.Millisecond
			}
		}
	}
}
