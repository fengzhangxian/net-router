package app

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

type gatewayProbeResult uint8

const (
	gatewayProbeUnknown gatewayProbeResult = iota
	gatewayProbeReachable
	gatewayProbeUnreachable
)

const (
	gatewayProbeTimeout      = 6 * time.Second
	gatewayProbeMaxInFlight  = 4
	gatewayNeighborPermanent = 6 // NL_NEIGHBOR_STATE.NlnsPermanent
	upstreamProbeTimeout     = 2500 * time.Millisecond
	ipUnicastIF              = 31 // IP_UNICAST_IF from ws2ipdef.h
)

// defaultLineProbeTargets are overridable fallback IPv4 endpoints for verifying
// upstream reachability on a physical interface. Callers can replace them via
// AppSettings.LineProbeTargets or disable probing via LineProbeDisabled.
var defaultLineProbeTargets = []string{
	"223.5.5.5:443",
	"1.12.12.12:443",
}

func effectiveLineProbeTargets(settings AppSettings) []string {
	if settings.LineProbeDisabled {
		return nil
	}
	if len(settings.LineProbeTargets) > 0 {
		return append([]string(nil), settings.LineProbeTargets...)
	}
	return append([]string(nil), defaultLineProbeTargets...)
}

// lineProbeExclusionPrefixes returns /32 CIDRs for the active IPv4 probe targets
// so FlClash TUN route-exclude-address always bypasses them and never fakes TCP
// handshakes or diverts upstream reachability probes.
func lineProbeExclusionPrefixes(settings AppSettings) []string {
	targets := effectiveLineProbeTargets(settings)
	if len(targets) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(targets))
	out := make([]string, 0, len(targets))
	for _, target := range targets {
		host, _, err := net.SplitHostPort(target)
		if err != nil {
			continue
		}
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is4() {
			continue
		}
		prefix := netip.PrefixFrom(addr.Unmap(), 32).String()
		if _, dup := seen[prefix]; dup {
			continue
		}
		seen[prefix] = struct{}{}
		out = append(out, prefix)
	}
	return out
}

// MIB_IPNET_ROW2 from netioapi.h. SOCKADDR_INET is 28 bytes, followed by the
// 4-byte interface index so the 8-byte LUID starts at offset 32 on all targets.
type gatewayNeighborRow struct {
	Address               winipcfg.RawSockaddrInet
	InterfaceIndex        uint32
	InterfaceLUID         uint64
	PhysicalAddress       [windows.IF_MAX_PHYS_ADDRESS_LENGTH]byte
	PhysicalAddressLength uint32
	State                 uint32
	Flags                 uint8
	_                     [3]byte
	ReachabilityTime      uint32
}

type gatewayProbeLimiter struct {
	mu       sync.Mutex
	inFlight map[uint32]struct{}
}

var (
	gatewayProbeDLL             = windows.NewLazySystemDLL("iphlpapi.dll")
	gatewayProbeGetNeighbor     = gatewayProbeDLL.NewProc("GetIpNetEntry2")
	gatewayProbeResolveNeighbor = gatewayProbeDLL.NewProc("ResolveIpNetEntry2")
	gatewayProbeGetBestRoute2   = gatewayProbeDLL.NewProc("GetBestRoute2")
	gatewayProbes               gatewayProbeLimiter
	upstreamProbes              gatewayProbeLimiter
)

// probeIPv4Gateway checks only adjacency to the gateway, not internet access.
func probeIPv4Gateway(interfaceIndex int, gateway netip.Addr) gatewayProbeResult {
	gateway = gateway.Unmap()
	if interfaceIndex <= 0 || uint64(interfaceIndex) > uint64(^uint32(0)) || !gateway.Is4() ||
		gateway.IsLoopback() || gateway.IsUnspecified() || gateway.IsMulticast() ||
		gateway == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return gatewayProbeUnknown
	}
	index := uint32(interfaceIndex)
	deadline := time.Now().Add(gatewayProbeTimeout)
	return gatewayProbes.run(index, deadline, func() gatewayProbeResult {
		return resolveIPv4Gateway(index, gateway, deadline)
	})
}

func (p *gatewayProbeLimiter) run(index uint32, deadline time.Time, probe func() gatewayProbeResult) gatewayProbeResult {
	p.mu.Lock()
	if _, busy := p.inFlight[index]; busy || len(p.inFlight) >= gatewayProbeMaxInFlight {
		p.mu.Unlock()
		return gatewayProbeUnknown
	}
	if p.inFlight == nil {
		p.inFlight = make(map[uint32]struct{})
	}
	p.inFlight[index] = struct{}{}
	p.mu.Unlock()

	// IP Helper does not expose cancellation. Keep its slot until the actual
	// call returns, even if its caller has already stopped waiting.
	done := make(chan gatewayProbeResult, 1)
	go func() {
		result := probe()
		p.mu.Lock()
		delete(p.inFlight, index)
		p.mu.Unlock()
		done <- result
	}()
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case result := <-done:
		return result
	case <-timer.C:
		return gatewayProbeUnknown
	}
}

func resolveIPv4Gateway(index uint32, gateway netip.Addr, deadline time.Time) gatewayProbeResult {
	if gatewayProbeGetNeighbor.Find() != nil || gatewayProbeResolveNeighbor.Find() != nil {
		return gatewayProbeUnknown
	}
	row := gatewayNeighborRow{InterfaceIndex: index}
	if err := row.Address.SetAddr(gateway); err != nil {
		return gatewayProbeUnknown
	}

	// ResolveIpNetEntry2 refreshes the existing neighbor entry before sending
	// ARP. Do not run it on a permanent entry: that could disturb static ARP.
	existing := row
	status, _, _ := gatewayProbeGetNeighbor.Call(uintptr(unsafe.Pointer(&existing)))
	switch windows.Errno(status) {
	case 0:
		if existing.State == gatewayNeighborPermanent {
			return gatewayProbeUnknown
		}
	case windows.ERROR_NOT_FOUND: // No matching neighbor entry on this interface.
	default:
		return gatewayProbeUnknown
	}
	if !time.Now().Before(deadline) {
		return gatewayProbeUnknown
	}

	status, _, _ = gatewayProbeResolveNeighbor.Call(uintptr(unsafe.Pointer(&row)), 0)
	return classifyIPv4GatewayProbe(windows.Errno(status), index, row)
}

func classifyIPv4GatewayProbe(status windows.Errno, index uint32, row gatewayNeighborRow) gatewayProbeResult {
	switch status {
	case 0:
		if row.InterfaceIndex == index && row.PhysicalAddressLength > 0 && row.PhysicalAddressLength <= uint32(len(row.PhysicalAddress)) {
			return gatewayProbeReachable
		}
	case windows.ERROR_BAD_NET_NAME: // The requested neighbor is unreachable.
		return gatewayProbeUnreachable
	}
	return gatewayProbeUnknown
}

// ipUnicastIFValue converts a Windows IPv4 interface index into the network
// byte order integer value expected by IP_UNICAST_IF.
func ipUnicastIFValue(index uint32) int {
	var be [4]byte
	binary.BigEndian.PutUint32(be[:], index)
	return int(binary.NativeEndian.Uint32(be[:]))
}

// ipForwardRouteStaysOnInterface checks via GetBestRoute2 whether Windows will
// actually route packets bound to interfaceIndex toward dst out that same
// interface. When IPv4 Forwarding is enabled on a secondary interface, Windows
// can silently divert IP_UNICAST_IF sockets onto the lower-metric primary NIC
// or a TUN adapter, causing false negatives or TUN hijacking.
func ipForwardRouteStaysOnInterface(index uint32, source, dst netip.Addr) bool {
	if gatewayProbeGetBestRoute2.Find() != nil {
		return true
	}
	var srcSA, dstSA winipcfg.RawSockaddrInet
	if source.IsValid() {
		if err := srcSA.SetAddr(source); err != nil {
			return false
		}
	}
	if err := dstSA.SetAddr(dst); err != nil {
		return false
	}
	var route winipcfg.MibIPforwardRow2
	var bestSrc winipcfg.RawSockaddrInet
	var srcPtr uintptr
	if source.IsValid() {
		srcPtr = uintptr(unsafe.Pointer(&srcSA))
	}
	status, _, _ := gatewayProbeGetBestRoute2.Call(
		0,
		uintptr(index),
		srcPtr,
		uintptr(unsafe.Pointer(&dstSA)),
		0,
		uintptr(unsafe.Pointer(&route)),
		uintptr(unsafe.Pointer(&bestSrc)),
	)
	return windows.Errno(status) == 0 && route.InterfaceIndex == index
}

// probeIPv4Upstream verifies that a specific IPv4 interface can reach at least
// one configured upstream endpoint. Binding both IP_UNICAST_IF and the
// interface's local IPv4 address, pre-checking GetBestRoute2, and completing a
// TLS handshake on port 443 prevent false positives from TUN TCP capture and
// false negatives when Forwarding=Enabled diverts secondary-NIC traffic.
func probeIPv4Upstream(interfaceIndex int, source netip.Addr, targets []string) gatewayProbeResult {
	source = source.Unmap()
	if interfaceIndex <= 0 || uint64(interfaceIndex) > uint64(^uint32(0)) ||
		!source.Is4() || source.IsLoopback() || source.IsUnspecified() || source.IsMulticast() ||
		len(targets) == 0 {
		return gatewayProbeUnknown
	}
	index := uint32(interfaceIndex)
	deadline := time.Now().Add(upstreamProbeTimeout + 500*time.Millisecond)
	return upstreamProbes.run(index, deadline, func() gatewayProbeResult {
		return dialIPv4UpstreamTargets(index, source, targets, upstreamProbeTimeout)
	})
}

func dialIPv4UpstreamTargets(index uint32, source netip.Addr, targets []string, timeout time.Duration) gatewayProbeResult {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	type dialOutcome struct {
		ok            bool
		indeterminate bool
	}
	outcomes := make(chan dialOutcome, len(targets))
	localAddr := &net.TCPAddr{IP: net.IP(source.AsSlice())}
	ifOptVal := ipUnicastIFValue(index)

	for _, target := range targets {
		target := target
		go func() {
			host, port, splitErr := net.SplitHostPort(target)
			if splitErr != nil {
				outcomes <- dialOutcome{indeterminate: true}
				return
			}
			dstAddr, parseErr := netip.ParseAddr(host)
			if parseErr != nil || !dstAddr.Is4() {
				outcomes <- dialOutcome{indeterminate: true}
				return
			}
			if !ipForwardRouteStaysOnInterface(index, source, dstAddr.Unmap()) {
				outcomes <- dialOutcome{indeterminate: true}
				return
			}
			var optErr error
			dialer := net.Dialer{
				LocalAddr: localAddr,
				Timeout:   timeout,
				Control: func(_, _ string, rawConn syscall.RawConn) error {
					var sockErr error
					if ctrlErr := rawConn.Control(func(fd uintptr) {
						sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIF, ifOptVal)
					}); ctrlErr != nil {
						optErr = ctrlErr
						return ctrlErr
					}
					if sockErr != nil {
						optErr = sockErr
					}
					return sockErr
				},
			}
			conn, err := dialer.DialContext(ctx, "tcp4", target)
			if err != nil {
				isSockOpt := optErr != nil && (errors.Is(optErr, windows.WSAENOPROTOOPT) || errors.Is(optErr, windows.WSAEINVAL))
				outcomes <- dialOutcome{ok: false, indeterminate: isSockOpt}
				return
			}
			if port == "443" {
				// Require a real TLS ServerHello on port 443 so a local TUN
				// system stack completing the TCP SYN-ACK cannot mask an
				// unreachable upstream.
				tlsConn := tls.Client(conn, &tls.Config{InsecureSkipVerify: true})
				hsErr := tlsConn.HandshakeContext(ctx)
				_ = tlsConn.Close()
				if hsErr != nil {
					outcomes <- dialOutcome{ok: false}
					return
				}
				outcomes <- dialOutcome{ok: true}
				return
			}
			_ = conn.Close()
			outcomes <- dialOutcome{ok: true}
		}()
	}

	indeterminate := 0
	for range targets {
		out := <-outcomes
		if out.ok {
			cancel()
			return gatewayProbeReachable
		}
		if out.indeterminate {
			indeterminate++
		}
	}
	if indeterminate == len(targets) {
		return gatewayProbeUnknown
	}
	return gatewayProbeUnreachable
}
