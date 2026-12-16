//go:build windows

package gateway

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	nrptPolicyRootPath      = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`
	nrptGatewaySubkey       = nrptPolicyRootPath + `\` + DefaultNRPTGUID
	nrptLegacySubkey        = nrptPolicyRootPath + `\` + NRPTCommentTag
	nrptConfigOptionGeneric = 0x8 // DNS_POLICY_CONFIG_GENERIC_DNS_SERVERS
)

var (
	modDNSAPI         = windows.NewLazySystemDLL("dnsapi.dll")
	procDNSFlushCache = modDNSAPI.NewProc("DnsFlushResolverCache")
)

// InstallNRPT writes a catch-all "." NRPT policy under a deterministic braced
// GUID subkey pointing Windows Dnscache to Net Router's loopback DNS listener
// (e.g. 127.0.0.53) so Net Router resolves domains BEFORE any proxy TUN DNS.
// More-specific existing NRPT rules (e.g. ".link") remain intact and win by
// longest suffix match.
func InstallNRPT(dnsIP string) error {
	dnsIP = strings.TrimSpace(dnsIP)
	if dnsIP == "" {
		return errors.New("NRPT DNS IP is empty")
	}
	// Remove legacy non-GUID key if present from an older build.
	_ = registry.DeleteKey(registry.LOCAL_MACHINE, nrptLegacySubkey)

	key, _, err := registry.CreateKey(registry.LOCAL_MACHINE, nrptGatewaySubkey, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return fmt.Errorf("create NRPT registry key: %w", err)
	}
	committed := false
	defer func() {
		_ = key.Close()
		if !committed {
			_ = registry.DeleteKey(registry.LOCAL_MACHINE, nrptGatewaySubkey)
		}
	}()

	// Write metadata values before ConfigOptions so Dnscache never observes an
	// enabled policy missing Name or GenericDNSServers.
	if err = key.SetDWordValue("Version", 2); err != nil {
		return fmt.Errorf("set NRPT Version: %w", err)
	}
	if err = key.SetStringsValue("Name", []string{"."}); err != nil {
		return fmt.Errorf("set NRPT Name: %w", err)
	}
	if err = key.SetStringValue("GenericDNSServers", dnsIP); err != nil {
		return fmt.Errorf("set NRPT GenericDNSServers: %w", err)
	}
	if err = key.SetStringValue("Comment", NRPTCommentTag); err != nil {
		return fmt.Errorf("set NRPT Comment: %w", err)
	}
	if err = key.SetDWordValue("ConfigOptions", nrptConfigOptionGeneric); err != nil {
		return fmt.Errorf("set NRPT ConfigOptions: %w", err)
	}
	committed = true
	notifyDnscacheParamChange()
	flushOSDNSCache()
	return nil
}

// CleanupNRPT removes only Net Router's NRPT policy key(s), notifies Dnscache,
// and flushes Windows DNS cache, leaving all other apps' NRPT rules untouched.
func CleanupNRPT() error {
	var firstErr error
	for _, sub := range []string{nrptGatewaySubkey, nrptLegacySubkey} {
		if err := registry.DeleteKey(registry.LOCAL_MACHINE, sub); err != nil && !errors.Is(err, registry.ErrNotExist) && firstErr == nil {
			firstErr = fmt.Errorf("delete NRPT registry key: %w", err)
		}
	}
	notifyDnscacheParamChange()
	flushOSDNSCache()
	return firstErr
}

// notifyDnscacheParamChange sends SERVICE_CONTROL_PARAMCHANGE to Windows'
// Dnscache service via SCM so DnsPolicyConfig edits take effect immediately.
func notifyDnscacheParamChange() {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return
	}
	defer windows.CloseServiceHandle(scm)
	svcName, err := windows.UTF16PtrFromString("Dnscache")
	if err != nil {
		return
	}
	svc, err := windows.OpenService(scm, svcName, windows.SERVICE_PAUSE_CONTINUE|windows.SERVICE_USER_DEFINED_CONTROL|windows.SERVICE_INTERROGATE)
	if err != nil {
		return
	}
	defer windows.CloseServiceHandle(svc)
	var status windows.SERVICE_STATUS
	_ = windows.ControlService(svc, windows.SERVICE_CONTROL_PARAMCHANGE, &status)
}

func flushOSDNSCache() {
	if procDNSFlushCache.Find() == nil {
		_, _, _ = procDNSFlushCache.Call()
	}
}
