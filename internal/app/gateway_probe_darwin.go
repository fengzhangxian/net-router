//go:build darwin

package app

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// macOS IP_BOUND_IF (from <netinet/in.h>): binds an IPv4 socket strictly to a
// specific BSD interface index so probes never escape onto another NIC or utun.
const darwinIPBoundIF = 25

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
		iface, err := net.InterfaceByIndex(interfaceIndex)
		if err != nil {
			return gatewayProbeUnknown
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		// Probe gateway adjacency bound to the specific interface.
		if pingErr := exec.CommandContext(ctx, "/sbin/ping", "-c", "1", "-t", "1", "-b", iface.Name, gateway.String()).Run(); pingErr == nil {
			return gatewayProbeReachable
		}
		// Fallback: check ARP cache in case the gateway drops ICMP echo.
		arpCtx, arpCancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		defer arpCancel()
		out, arpErr := exec.CommandContext(arpCtx, "/usr/sbin/arp", "-an", "-i", iface.Name).Output()
		if arpErr != nil {
			return gatewayProbeUnknown
		}
		needle := "(" + gateway.String() + ")"
		for _, line := range strings.Split(string(out), "\n") {
			if strings.Contains(line, needle) {
				if strings.Contains(strings.ToLower(line), "incomplete") {
					return gatewayProbeUnreachable
				}
				return gatewayProbeReachable
			}
		}
		return gatewayProbeUnreachable
	})
}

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
		return dialDarwinIPv4UpstreamTargets(interfaceIndex, source, targets, upstreamProbeTimeout)
	})
}

func dialDarwinIPv4UpstreamTargets(index int, source netip.Addr, targets []string, timeout time.Duration) gatewayProbeResult {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	type dialOutcome struct {
		ok            bool
		indeterminate bool
	}
	outcomes := make(chan dialOutcome, len(targets))
	localAddr := &net.TCPAddr{IP: net.IP(source.AsSlice())}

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
			dialer := net.Dialer{
				LocalAddr: localAddr,
				Timeout:   timeout,
				Control: func(_, _ string, rawConn syscall.RawConn) error {
					var sockErr error
					if ctrlErr := rawConn.Control(func(fd uintptr) {
						sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, darwinIPBoundIF, index)
					}); ctrlErr != nil {
						return ctrlErr
					}
					return sockErr
				},
			}
			conn, err := dialer.DialContext(ctx, "tcp4", target)
			if err != nil {
				outcomes <- dialOutcome{ok: false}
				return
			}
			if port == "443" {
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
