//go:build !windows

package gateway

import "net/netip"

type ProcessInfo struct {
	PID  uint32
	Name string
	Path string
}

type LocalProxyListener struct {
	Port        uint16
	Addr        string
	Protocol    string
	ProcessName string
	PID         uint32
}

func DiscoverLocalProxyListeners(_ map[string]bool) []LocalProxyListener {
	return nil
}

func LookupTCPProcess(_ netip.Addr, _ uint16) (ProcessInfo, bool) {
	return ProcessInfo{}, false
}

func LookupTCPProcess4Tuple(_ netip.Addr, _ uint16, _ netip.Addr, _ uint16) (ProcessInfo, bool) {
	return ProcessInfo{}, false
}

func LookupUDPProcess(_ netip.Addr, _ uint16) (ProcessInfo, bool) {
	return ProcessInfo{}, false
}

func FindTCPListenerProcess(_ uint16) (ProcessInfo, bool) {
	return ProcessInfo{}, false
}
