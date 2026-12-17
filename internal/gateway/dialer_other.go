//go:build !windows

package gateway

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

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

func DialBoundTCP(ctx context.Context, adapter AdapterBinding, targetAddr string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	if isLoopbackTarget(targetAddr) {
		return dialer.DialContext(ctx, "tcp4", targetAddr)
	}
	if !adapter.Valid() {
		return nil, fmt.Errorf("outbound adapter %q is not ready for direct TCP dial to %s", adapter.Name, targetAddr)
	}
	dialer.LocalAddr = &net.TCPAddr{IP: net.IP(adapter.LocalIP.AsSlice())}
	return dialer.DialContext(ctx, "tcp4", targetAddr)
}

func DialBoundUDP(ctx context.Context, adapter AdapterBinding, targetAddr string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	if isLoopbackTarget(targetAddr) {
		return dialer.DialContext(ctx, "udp4", targetAddr)
	}
	if !adapter.Valid() {
		return nil, fmt.Errorf("outbound adapter %q is not ready for direct UDP dial to %s", adapter.Name, targetAddr)
	}
	dialer.LocalAddr = &net.UDPAddr{IP: net.IP(adapter.LocalIP.AsSlice())}
	return dialer.DialContext(ctx, "udp4", targetAddr)
}

func ListenBoundUDP(ctx context.Context, adapter AdapterBinding) (net.PacketConn, error) {
	if !adapter.Valid() {
		return nil, fmt.Errorf("outbound adapter %q is not ready for bound UDP listen", adapter.Name)
	}
	bindAddr := netip.AddrPortFrom(adapter.LocalIP, 0).String()
	return (&net.ListenConfig{}).ListenPacket(ctx, "udp4", bindAddr)
}
