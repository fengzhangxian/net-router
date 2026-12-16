//go:build !windows

package gateway

import (
	"context"
	"net"
	"net/netip"
	"time"
)

func DialBoundTCP(ctx context.Context, adapter AdapterBinding, targetAddr string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	if adapter.Valid() {
		dialer.LocalAddr = &net.TCPAddr{IP: net.IP(adapter.LocalIP.AsSlice())}
	}
	return dialer.DialContext(ctx, "tcp4", targetAddr)
}

func DialBoundUDP(ctx context.Context, adapter AdapterBinding, targetAddr string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	if adapter.Valid() {
		dialer.LocalAddr = &net.UDPAddr{IP: net.IP(adapter.LocalIP.AsSlice())}
	}
	return dialer.DialContext(ctx, "udp4", targetAddr)
}

func ListenBoundUDP(ctx context.Context, adapter AdapterBinding) (net.PacketConn, error) {
	bindAddr := "0.0.0.0:0"
	if adapter.Valid() {
		bindAddr = netip.AddrPortFrom(adapter.LocalIP, 0).String()
	}
	return (&net.ListenConfig{}).ListenPacket(ctx, "udp4", bindAddr)
}
