package gateway

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	socks5Version     = 0x05
	socks5AuthNone    = 0x00
	socks5CmdConnect  = 0x01
	socks5CmdUDPAssoc = 0x03
	socks5AtypIPv4    = 0x01
	socks5AtypDomain  = 0x03
	socks5AtypIPv6    = 0x04
)

func dialUpstreamProxyTCP(ctx context.Context, proxyAddr string, uplink AdapterBinding) (net.Conn, error) {
	if uplink.Valid() && !isLoopbackProxyAddr(proxyAddr) {
		return DialBoundTCP(ctx, uplink, proxyAddr)
	}
	d := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}
	return d.DialContext(ctx, "tcp", proxyAddr)
}

func isLoopbackProxyAddr(addr string) bool {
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

var bareProxyProtoCache sync.Map // hostPort -> "http" | "socks5"

// ResetBareProxyProtoCache clears cached bare host:port protocol guesses
// (called when upstream proxy settings change so a slow first SOCKS5 greeting
// never permanently sticks an endpoint as HTTP-only).
func ResetBareProxyProtoCache() {
	bareProxyProtoCache.Range(func(k, _ any) bool {
		bareProxyProtoCache.Delete(k)
		return true
	})
}

func splitUpstreamProxyScheme(raw string) (scheme, hostPort string) {
	trimmed := strings.TrimSpace(raw)
	if idx := strings.Index(trimmed, "://"); idx > 0 {
		return strings.ToLower(trimmed[:idx]), strings.TrimSpace(trimmed[idx+3:])
	}
	return "", trimmed
}

// errProxyRemoteConnect marks errors returned by a healthy upstream proxy when
// the remote target itself refused or timed out (distinct from local proxy
// unreachable or protocol mismatch).
var errProxyRemoteConnect = errors.New("upstream proxy remote connect failed")

// errProxyDialFailed marks TCP connect failures to the upstream proxy itself
// (e.g. proxy stopped / connection refused) so bare host:port auto-detection
// and DNS failover do not waste a second full TCP dial timeout.
var errProxyDialFailed = errors.New("upstream proxy tcp dial failed")

// DialUpstreamProxyTCPBound dials an upstream proxy supporting SOCKS5
// ("socks5://host:port"), HTTP CONNECT ("http://host:port"), or bare
// "host:port" (auto-detects SOCKS5 vs HTTP CONNECT using a fast 350ms greeting
// probe only, then applies the caller's full ctx deadline for remote connect).
func DialUpstreamProxyTCPBound(ctx context.Context, proxyAddr string, uplink AdapterBinding, targetHost string, targetPort uint16) (net.Conn, error) {
	scheme, hostPort := splitUpstreamProxyScheme(proxyAddr)
	if hostPort == "" {
		return nil, errors.New("upstream proxy address is empty")
	}
	switch scheme {
	case "http":
		return dialHTTPConnectTCPBound(ctx, hostPort, uplink, targetHost, targetPort)
	case "socks5", "socks5h", "socks":
		return DialSOCKS5TCPBound(ctx, hostPort, uplink, targetHost, targetPort)
	default:
		if cached, ok := bareProxyProtoCache.Load(hostPort); ok {
			switch cached {
			case "socks5":
				conn, err := DialSOCKS5TCPBound(ctx, hostPort, uplink, targetHost, targetPort)
				if err == nil || errors.Is(err, errProxyRemoteConnect) || errors.Is(err, errProxyDialFailed) {
					return conn, err
				}
				bareProxyProtoCache.Delete(hostPort)
			case "http":
				conn, err := dialHTTPConnectTCPBound(ctx, hostPort, uplink, targetHost, targetPort)
				if err == nil || errors.Is(err, errProxyRemoteConnect) || errors.Is(err, errProxyDialFailed) {
					return conn, err
				}
				bareProxyProtoCache.Delete(hostPort)
			}
		}
		// Probe SOCKS5 with a 350ms deadline ONLY for the local 2-byte greeting,
		// then restore the full ctx deadline for remote CONNECT so slow overseas
		// targets (>350ms) never spuriously fail or fall back to HTTP.
		conn, err := dialSOCKS5TCPBoundWithGreetingTimeout(ctx, hostPort, uplink, targetHost, targetPort, 350*time.Millisecond)
		if err == nil {
			bareProxyProtoCache.Store(hostPort, "socks5")
			return conn, nil
		}
		if errors.Is(err, errProxyDialFailed) {
			return nil, err
		}
		if errors.Is(err, errProxyRemoteConnect) {
			bareProxyProtoCache.Store(hostPort, "socks5")
			return nil, err
		}
		if httpConn, httpErr := dialHTTPConnectTCPBound(ctx, hostPort, uplink, targetHost, targetPort); httpErr == nil {
			bareProxyProtoCache.Store(hostPort, "http")
			return httpConn, nil
		} else if errors.Is(httpErr, errProxyRemoteConnect) {
			bareProxyProtoCache.Store(hostPort, "http")
			return nil, httpErr
		} else if errors.Is(httpErr, errProxyDialFailed) {
			return nil, httpErr
		}
		return nil, err
	}
}

func dialSOCKS5TCPBoundWithGreetingTimeout(ctx context.Context, hostPort string, uplink AdapterBinding, targetHost string, targetPort uint16, greetingTimeout time.Duration) (net.Conn, error) {
	conn, err := dialUpstreamProxyTCP(ctx, hostPort, uplink)
	if err != nil {
		return nil, fmt.Errorf("%w: dial upstream proxy %s: %w", errProxyDialFailed, hostPort, err)
	}
	greetDeadline := time.Now().Add(greetingTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(greetDeadline) {
		greetDeadline = ctxDeadline
	}
	_ = conn.SetDeadline(greetDeadline)
	if err = socks5Handshake(conn); err != nil {
		conn.Close()
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	}
	if err = socks5SendRequest(conn, socks5CmdConnect, targetHost, targetPort); err != nil {
		conn.Close()
		return nil, fmt.Errorf("%w: %w", errProxyRemoteConnect, err)
	}
	if _, _, err = socks5ReadReply(conn); err != nil {
		conn.Close()
		return nil, fmt.Errorf("%w: %w", errProxyRemoteConnect, err)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func dialHTTPConnectTCPBound(ctx context.Context, hostPort string, uplink AdapterBinding, targetHost string, targetPort uint16) (net.Conn, error) {
	conn, err := dialUpstreamProxyTCP(ctx, hostPort, uplink)
	if err != nil {
		return nil, fmt.Errorf("%w: dial upstream http proxy %s: %w", errProxyDialFailed, hostPort, err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	}
	authority := net.JoinHostPort(strings.TrimSpace(targetHost), strconv.Itoa(int(targetPort)))
	reqStr := "CONNECT " + authority + " HTTP/1.1\r\nHost: " + authority + "\r\nProxy-Connection: Keep-Alive\r\n\r\n"
	if _, err = io.WriteString(conn, reqStr); err != nil {
		conn.Close()
		return nil, fmt.Errorf("http connect write: %w", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("http connect read: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, fmt.Errorf("%w: http connect rejected: status %d", errProxyRemoteConnect, resp.StatusCode)
	}
	_ = conn.SetDeadline(time.Time{})
	if n := br.Buffered(); n > 0 {
		buffered, _ := br.Peek(n)
		return &prefixedConn{Conn: conn, prefix: append([]byte(nil), buffered...)}, nil
	}
	return conn, nil
}

// DialSOCKS5TCP dials an upstream SOCKS5 proxy (e.g. 127.0.0.1:7890) and
// requests CONNECT to targetHost:targetPort.
func DialSOCKS5TCP(ctx context.Context, proxyAddr, targetHost string, targetPort uint16) (net.Conn, error) {
	return DialSOCKS5TCPBound(ctx, proxyAddr, AdapterBinding{}, targetHost, targetPort)
}

// DialSOCKS5TCPBound dials an upstream SOCKS5 proxy, binding to uplink when
// proxyAddr is non-loopback so off-host proxies never re-enter WinTUN.
func DialSOCKS5TCPBound(ctx context.Context, proxyAddr string, uplink AdapterBinding, targetHost string, targetPort uint16) (net.Conn, error) {
	_, hostPort := splitUpstreamProxyScheme(proxyAddr)
	if hostPort == "" {
		return nil, errors.New("upstream proxy address is empty")
	}
	conn, err := dialUpstreamProxyTCP(ctx, hostPort, uplink)
	if err != nil {
		return nil, fmt.Errorf("%w: dial upstream proxy %s: %w", errProxyDialFailed, proxyAddr, err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	}

	if err = socks5Handshake(conn); err != nil {
		conn.Close()
		return nil, err
	}
	if err = socks5SendRequest(conn, socks5CmdConnect, targetHost, targetPort); err != nil {
		conn.Close()
		return nil, fmt.Errorf("%w: %w", errProxyRemoteConnect, err)
	}
	if _, _, err = socks5ReadReply(conn); err != nil {
		conn.Close()
		return nil, fmt.Errorf("%w: %w", errProxyRemoteConnect, err)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// SOCKS5UDPSession wraps an RFC 1928 UDP Associate relay.
type SOCKS5UDPSession struct {
	ctrlConn       net.Conn
	udpConn        *net.UDPConn
	relayAddr      *net.UDPAddr
	lastDeadlineNS int64
	closeOnce      sync.Once
}

func OpenSOCKS5UDP(ctx context.Context, proxyAddr string) (*SOCKS5UDPSession, error) {
	return OpenSOCKS5UDPBound(ctx, proxyAddr, AdapterBinding{})
}

func OpenSOCKS5UDPBound(ctx context.Context, proxyAddr string, uplink AdapterBinding) (*SOCKS5UDPSession, error) {
	scheme, hostPort := splitUpstreamProxyScheme(proxyAddr)
	if hostPort == "" {
		return nil, errors.New("upstream proxy address is empty")
	}
	if scheme == "http" {
		return nil, errors.New("http proxy does not support UDP associate")
	}
	if scheme == "" {
		if cached, ok := bareProxyProtoCache.Load(hostPort); ok && cached == "http" {
			return nil, errors.New("http proxy does not support UDP associate")
		}
	}
	ctrl, err := dialUpstreamProxyTCP(ctx, hostPort, uplink)
	if err != nil {
		return nil, fmt.Errorf("dial upstream socks5 udp %s: %w", proxyAddr, err)
	}
	hsDeadline := time.Now().Add(350 * time.Millisecond)
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(hsDeadline) {
		hsDeadline = deadline
	}
	_ = ctrl.SetDeadline(hsDeadline)
	if err = socks5Handshake(ctrl); err != nil {
		ctrl.Close()
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = ctrl.SetDeadline(deadline)
	} else {
		_ = ctrl.SetDeadline(time.Now().Add(5 * time.Second))
	}
	if err = socks5SendRequest(ctrl, socks5CmdUDPAssoc, "0.0.0.0", 0); err != nil {
		ctrl.Close()
		return nil, err
	}
	bndIP, bndPort, err := socks5ReadReply(ctrl)
	if err != nil {
		ctrl.Close()
		return nil, err
	}
	if bndPort == 0 {
		ctrl.Close()
		return nil, errors.New("socks5 udp associate returned port 0")
	}
	_ = ctrl.SetDeadline(time.Time{})

	if !bndIP.IsValid() || bndIP.IsUnspecified() {
		if remoteTCP, ok := ctrl.RemoteAddr().(*net.TCPAddr); ok && remoteTCP != nil {
			if parsed, ok2 := netip.AddrFromSlice(remoteTCP.IP); ok2 {
				bndIP = parsed.Unmap()
			}
		}
		if !bndIP.IsValid() || bndIP.IsUnspecified() {
			bndIP = netip.AddrFrom4([4]byte{127, 0, 0, 1})
		}
	}

	relay := &net.UDPAddr{IP: net.IP(bndIP.AsSlice()), Port: int(bndPort)}
	udpNet := "udp4"
	var listenAddr *net.UDPAddr
	if bndIP.Is6() {
		udpNet = "udp6"
		listenAddr = &net.UDPAddr{IP: net.IPv6zero, Port: 0}
	} else {
		listenAddr = &net.UDPAddr{IP: net.IPv4zero, Port: 0}
	}

	var udpConn *net.UDPConn
	if uplink.Valid() && !bndIP.IsLoopback() && bndIP.Is4() {
		pc, lErr := ListenBoundUDP(ctx, uplink)
		if lErr != nil {
			ctrl.Close()
			return nil, lErr
		}
		uc, ok := pc.(*net.UDPConn)
		if !ok {
			_ = pc.Close()
			ctrl.Close()
			return nil, errors.New("bound udp listener is not *net.UDPConn")
		}
		udpConn = uc
	} else {
		udpConn, err = net.ListenUDP(udpNet, listenAddr)
		if err != nil {
			ctrl.Close()
			return nil, err
		}
	}

	sess := &SOCKS5UDPSession{
		ctrlConn:  ctrl,
		udpConn:   udpConn,
		relayAddr: relay,
	}
	// Per RFC 1928, a UDP association terminates when its TCP control connection closes.
	go func() {
		var scratch [1]byte
		for {
			if _, rErr := ctrl.Read(scratch[:]); rErr != nil {
				_ = sess.Close()
				return
			}
		}
	}()
	return sess, nil
}

func (s *SOCKS5UDPSession) SendTo(dstHost string, dstPort uint16, payload []byte) error {
	pkt, err := encodeSOCKS5UDPPacket(dstHost, dstPort, payload)
	if err != nil {
		return err
	}
	_, err = s.udpConn.WriteToUDP(pkt, s.relayAddr)
	return err
}

// SendRaw writes a caller-assembled SOCKS5 UDP datagram (header + payload) with
// zero per-packet heap allocations or copies.
func (s *SOCKS5UDPSession) SendRaw(framed []byte) error {
	_, err := s.udpConn.WriteToUDP(framed, s.relayAddr)
	return err
}

// EncodeSOCKS5UDPHeader pre-encodes the fixed RFC 1928 UDP header once per session.
func EncodeSOCKS5UDPHeader(host string, port uint16) ([]byte, error) {
	return encodeSOCKS5UDPPacket(host, port, nil)
}

func (s *SOCKS5UDPSession) ResetReadDeadlineCache() {
	s.lastDeadlineNS = 0
}

// ReadFromAmortized reads the next UDP datagram while updating the socket read
// deadline at most once per second to avoid per-packet timer churn on hot flows.
func (s *SOCKS5UDPSession) ReadFromAmortized(buf []byte, timeout time.Duration) (netip.Addr, uint16, []byte, error) {
	var deadline time.Time
	if timeout > 0 {
		curNS := time.Now().UnixNano()
		if curNS-s.lastDeadlineNS > int64(time.Second) {
			deadline = time.Unix(0, curNS).Add(timeout)
			_ = s.udpConn.SetReadDeadline(deadline)
			s.lastDeadlineNS = curNS
		} else {
			deadline = time.Unix(0, s.lastDeadlineNS).Add(timeout)
		}
	}
	return s.readFromWithDeadline(buf, deadline)
}

func (s *SOCKS5UDPSession) ReadFrom(buf []byte, timeout time.Duration) (netip.Addr, uint16, []byte, error) {
	var deadline time.Time
	if timeout > 0 {
		deadline = time.Now().Add(timeout)
		_ = s.udpConn.SetReadDeadline(deadline)
		s.lastDeadlineNS = time.Now().UnixNano()
	}
	return s.readFromWithDeadline(buf, deadline)
}

func (s *SOCKS5UDPSession) readFromWithDeadline(buf []byte, deadline time.Time) (netip.Addr, uint16, []byte, error) {
	for {
		n, remote, err := s.udpConn.ReadFromUDP(buf)
		if err != nil {
			return netip.Addr{}, 0, nil, err
		}
		// Ignore stray/spoofed packets not coming from our negotiated relay endpoint.
		if s.relayAddr != nil && remote != nil {
			if remote.Port != s.relayAddr.Port || !remote.IP.Equal(s.relayAddr.IP) {
				if !deadline.IsZero() && time.Now().After(deadline) {
					return netip.Addr{}, 0, nil, errUDPTimeout
				}
				continue
			}
		}
		ip, port, payload, decErr := decodeSOCKS5UDPPacket(buf[:n])
		if decErr != nil {
			// Drop single malformed/fragmented datagrams instead of tearing down
			// the entire QUIC/game UDP session.
			if !deadline.IsZero() && time.Now().After(deadline) {
				return netip.Addr{}, 0, nil, errUDPTimeout
			}
			continue
		}
		return ip, port, payload, nil
	}
}

type udpTimeoutErr struct{}

func (udpTimeoutErr) Error() string   { return "i/o timeout" }
func (udpTimeoutErr) Timeout() bool   { return true }
func (udpTimeoutErr) Temporary() bool { return true }

var errUDPTimeout net.Error = udpTimeoutErr{}

func (s *SOCKS5UDPSession) Close() error {
	var err1, err2 error
	s.closeOnce.Do(func() {
		if s.udpConn != nil {
			err1 = s.udpConn.Close()
		}
		if s.ctrlConn != nil {
			err2 = s.ctrlConn.Close()
		}
	})
	if err1 != nil {
		return err1
	}
	return err2
}

func socks5Handshake(conn net.Conn) error {
	if _, err := conn.Write([]byte{socks5Version, 0x01, socks5AuthNone}); err != nil {
		return fmt.Errorf("socks5 greeting write: %w", err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return fmt.Errorf("socks5 greeting read: %w", err)
	}
	if resp[0] != socks5Version || resp[1] != socks5AuthNone {
		return fmt.Errorf("socks5 unsupported auth method: ver=%d method=%d", resp[0], resp[1])
	}
	return nil
}

func socks5SendRequest(conn net.Conn, cmd byte, host string, port uint16) error {
	buf := make([]byte, 0, 4+len(host)+4)
	buf = append(buf, socks5Version, cmd, 0x00)
	if addr, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(host), "[]")); err == nil {
		addr = addr.Unmap()
		if addr.Is4() {
			buf = append(buf, socks5AtypIPv4)
			a4 := addr.As4()
			buf = append(buf, a4[:]...)
		} else {
			buf = append(buf, socks5AtypIPv6)
			a16 := addr.As16()
			buf = append(buf, a16[:]...)
		}
	} else {
		h := strings.TrimSpace(host)
		if len(h) == 0 || len(h) > 255 {
			return fmt.Errorf("socks5 invalid target host %q", host)
		}
		buf = append(buf, socks5AtypDomain, byte(len(h)))
		buf = append(buf, h...)
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], port)
	buf = append(buf, p[:]...)
	if _, err := conn.Write(buf); err != nil {
		return fmt.Errorf("socks5 request write: %w", err)
	}
	return nil
}

func socks5ReadReply(conn net.Conn) (netip.Addr, uint16, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return netip.Addr{}, 0, fmt.Errorf("socks5 reply read: %w", err)
	}
	if hdr[0] != socks5Version {
		return netip.Addr{}, 0, fmt.Errorf("socks5 invalid reply version %d", hdr[0])
	}
	if hdr[1] != 0x00 {
		return netip.Addr{}, 0, fmt.Errorf("socks5 reply error code %d", hdr[1])
	}
	var bndIP netip.Addr
	switch hdr[3] {
	case socks5AtypIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return netip.Addr{}, 0, err
		}
		bndIP = netip.AddrFrom4(ip)
	case socks5AtypIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return netip.Addr{}, 0, err
		}
		bndIP = netip.AddrFrom16(ip).Unmap()
	case socks5AtypDomain:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return netip.Addr{}, 0, err
		}
		skip := make([]byte, int(l[0]))
		if _, err := io.ReadFull(conn, skip); err != nil {
			return netip.Addr{}, 0, err
		}
	default:
		return netip.Addr{}, 0, fmt.Errorf("socks5 unknown atyp %d", hdr[3])
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
		return netip.Addr{}, 0, err
	}
	return bndIP, binary.BigEndian.Uint16(portBuf[:]), nil
}

func encodeSOCKS5UDPPacket(host string, port uint16, payload []byte) ([]byte, error) {
	buf := make([]byte, 0, 10+len(host)+len(payload))
	buf = append(buf, 0x00, 0x00, 0x00) // RSV, FRAG
	if addr, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(host), "[]")); err == nil {
		addr = addr.Unmap()
		if addr.Is4() {
			buf = append(buf, socks5AtypIPv4)
			a4 := addr.As4()
			buf = append(buf, a4[:]...)
		} else {
			buf = append(buf, socks5AtypIPv6)
			a16 := addr.As16()
			buf = append(buf, a16[:]...)
		}
	} else {
		h := strings.TrimSpace(host)
		if len(h) == 0 || len(h) > 255 {
			return nil, fmt.Errorf("socks5 udp invalid host %q", host)
		}
		buf = append(buf, socks5AtypDomain, byte(len(h)))
		buf = append(buf, h...)
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], port)
	buf = append(buf, p[:]...)
	buf = append(buf, payload...)
	return buf, nil
}

func decodeSOCKS5UDPPacket(pkt []byte) (netip.Addr, uint16, []byte, error) {
	if len(pkt) < 10 || pkt[2] != 0x00 {
		return netip.Addr{}, 0, nil, errors.New("invalid socks5 udp packet")
	}
	pos := 4
	var ip netip.Addr
	switch pkt[3] {
	case socks5AtypIPv4:
		if len(pkt) < pos+4+2 {
			return netip.Addr{}, 0, nil, errors.New("short socks5 ipv4 udp packet")
		}
		var a4 [4]byte
		copy(a4[:], pkt[pos:pos+4])
		ip = netip.AddrFrom4(a4)
		pos += 4
	case socks5AtypIPv6:
		if len(pkt) < pos+16+2 {
			return netip.Addr{}, 0, nil, errors.New("short socks5 ipv6 udp packet")
		}
		var a16 [16]byte
		copy(a16[:], pkt[pos:pos+16])
		ip = netip.AddrFrom16(a16).Unmap()
		pos += 16
	case socks5AtypDomain:
		if len(pkt) < pos+1 {
			return netip.Addr{}, 0, nil, errors.New("short socks5 domain udp packet")
		}
		l := int(pkt[pos])
		pos++
		if len(pkt) < pos+l+2 {
			return netip.Addr{}, 0, nil, errors.New("short socks5 domain udp packet")
		}
		pos += l
	default:
		return netip.Addr{}, 0, nil, fmt.Errorf("unknown socks5 udp atyp %d", pkt[3])
	}
	port := binary.BigEndian.Uint16(pkt[pos : pos+2])
	pos += 2
	return ip, port, pkt[pos:], nil
}
