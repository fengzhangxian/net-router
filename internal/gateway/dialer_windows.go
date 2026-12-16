//go:build windows

package gateway

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

const ipUnicastIFOpt = 31 // IP_UNICAST_IF from ws2ipdef.h

func ipUnicastIFParam(index uint32) int {
	var be [4]byte
	binary.BigEndian.PutUint32(be[:], index)
	return int(binary.NativeEndian.Uint32(be[:]))
}

func isLoopbackTarget(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		host = strings.TrimSpace(addr)
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().IsLoopback()
	}
	return false
}

func bindSocketToAdapter(adapter AdapterBinding) func(network, address string, c syscall.RawConn) error {
	if adapter.Index == 0 {
		return nil
	}
	ifParam := ipUnicastIFParam(adapter.Index)
	return func(network, address string, c syscall.RawConn) error {
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIFOpt, ifParam)
		}); err != nil {
			return err
		}
		return sockErr
	}
}

// DialBoundTCP opens an IPv4 TCP connection explicitly bound to the given
// physical NIC or VPN adapter so it bypasses all TUN routes cleanly.
// For non-loopback targets, an invalid adapter returns an error instead of
// dialing unbound (which would loop back into Net Router's /1 WinTUN routes).
func DialBoundTCP(ctx context.Context, adapter AdapterBinding, targetAddr string) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	if isLoopbackTarget(targetAddr) {
		return dialer.DialContext(ctx, "tcp4", targetAddr)
	}
	if !adapter.Valid() {
		return nil, fmt.Errorf("outbound adapter %q is not ready for direct TCP dial to %s", adapter.Name, targetAddr)
	}
	dialer.LocalAddr = &net.TCPAddr{IP: net.IP(adapter.LocalIP.AsSlice())}
	dialer.Control = bindSocketToAdapter(adapter)
	return dialer.DialContext(ctx, "tcp4", targetAddr)
}

// DialBoundUDP opens a connected IPv4 UDP socket explicitly bound to adapter.
// Refuses to dial non-loopback targets unbound to prevent routing loops.
func DialBoundUDP(ctx context.Context, adapter AdapterBinding, targetAddr string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	if isLoopbackTarget(targetAddr) {
		return dialer.DialContext(ctx, "udp4", targetAddr)
	}
	if !adapter.Valid() {
		return nil, fmt.Errorf("outbound adapter %q is not ready for direct UDP dial to %s", adapter.Name, targetAddr)
	}
	dialer.LocalAddr = &net.UDPAddr{IP: net.IP(adapter.LocalIP.AsSlice())}
	dialer.Control = bindSocketToAdapter(adapter)
	return dialer.DialContext(ctx, "udp4", targetAddr)
}

// ListenBoundUDP creates an unconnected IPv4 UDP PacketConn bound to adapter.
func ListenBoundUDP(ctx context.Context, adapter AdapterBinding) (net.PacketConn, error) {
	if !adapter.Valid() {
		return nil, fmt.Errorf("outbound adapter %q is not ready for bound UDP listen", adapter.Name)
	}
	lc := net.ListenConfig{
		Control: bindSocketToAdapter(adapter),
	}
	bindAddr := netip.AddrPortFrom(adapter.LocalIP, 0).String()
	pc, err := lc.ListenPacket(ctx, "udp4", bindAddr)
	if err != nil {
		return nil, fmt.Errorf("bind udp on %s: %w", adapter.Name, err)
	}
	return pc, nil
}
