//go:build windows

package gateway

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

func newTestNetstackPair(t *testing.T, engine *Engine) (*stack.Stack, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())

	srvStack, srvEP, err := buildNetstack(ctx, 1500, engine)
	if err != nil {
		cancel()
		t.Fatalf("buildNetstack failed: %v", err)
	}

	cliStack := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	cliEP := channel.New(1024, 1500, "")
	if tcpErr := cliStack.CreateNIC(1, cliEP); tcpErr != nil {
		cancel()
		srvEP.Close()
		srvStack.Close()
		t.Fatalf("client CreateNIC failed: %v", tcpErr)
	}
	if tcpErr := cliStack.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: netip.MustParsePrefix("198.19.254.1/30"),
	}, stack.AddressProperties{}); tcpErr != nil {
		cancel()
		cliEP.Close()
		cliStack.Close()
		srvEP.Close()
		srvStack.Close()
		t.Fatalf("client AddProtocolAddress failed: %v", tcpErr)
	}
	cliStack.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: 1},
	})

	var wg sync.WaitGroup
	bridge := func(src, dst *channel.Endpoint) {
		defer wg.Done()
		for {
			pkt := src.ReadContext(ctx)
			if pkt == nil {
				return
			}
			raw := make([]byte, pkt.Size())
			off := 0
			for _, s := range pkt.AsSlices() {
				off += copy(raw[off:], s)
			}
			pkt.DecRef()

			pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(raw),
			})
			dst.InjectInbound(header.IPv4ProtocolNumber, pb)
			pb.DecRef()
		}
	}
	wg.Add(2)
	go bridge(cliEP, srvEP)
	go bridge(srvEP, cliEP)

	cleanup := func() {
		cancel()
		cliEP.Close()
		srvEP.Close()
		cliStack.Close()
		srvStack.Close()
		wg.Wait()
	}
	return cliStack, cleanup
}

func TestNetstackE2E_TCPProxySNIAndHalfClose(t *testing.T) {
	// Start a mock SOCKS5 proxy that asserts ATYP=DOMAIN "www.google.com":443
	// and echoes the ClientHello payload followed by an HTTP 204 marker after client half-close.
	var (
		gotTargetHost string
		gotTargetPort uint16
		gotClientData []byte
		mu            sync.Mutex
	)
	socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock socks5: %v", err)
	}
	defer socksLn.Close()

	go func() {
		for {
			c, aErr := socksLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				// Greeting: VER=5, NMETHODS, METHODS
				var hdr [2]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil {
					return
				}
				methods := make([]byte, hdr[1])
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00})

				// Request: VER, CMD, RSV, ATYP
				var reqHdr [4]byte
				if _, err := io.ReadFull(conn, reqHdr[:]); err != nil {
					return
				}
				var host string
				switch reqHdr[3] {
				case 0x01:
					var ip [4]byte
					_, _ = io.ReadFull(conn, ip[:])
					host = net.IP(ip[:]).String()
				case 0x03:
					var l [1]byte
					_, _ = io.ReadFull(conn, l[:])
					hb := make([]byte, l[0])
					_, _ = io.ReadFull(conn, hb)
					host = string(hb)
				}
				var portBuf [2]byte
				_, _ = io.ReadFull(conn, portBuf[:])
				port := binary.BigEndian.Uint16(portBuf[:])

				// Reply success
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})

				// Read until client CloseWrite (EOF) to verify half-close works cleanly!
				data, _ := io.ReadAll(conn)
				mu.Lock()
				gotTargetHost = host
				gotTargetPort = port
				gotClientData = data
				mu.Unlock()
				_, _ = conn.Write([]byte("HTTP/1.1 204 No Content\r\n\r\n"))
			}(c)
		}
	}()

	eng := NewEngine(Config{EnableNRPT: false})
	eng.UpdatePolicy(&PolicySnapshot{
		Mode:              "split",
		UpstreamProxyAddr: socksLn.Addr().String(),
		DirectByDefault:   false,
	})

	cliStack, cleanup := newTestNetstackPair(t, eng)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := gonet.DialContextTCP(ctx, cliStack, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{142, 251, 150, 119}),
		Port: 443,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("gonet.DialContextTCP failed: %v", err)
	}
	defer conn.Close()

	// Send a PQ-sized TLS 1.3 ClientHello split across 2 writes to verify multi-segment sniffing.
	hello := buildTLSClientHelloWithPadding("www.google.com", 1800)
	if _, err := conn.Write(hello[:250]); err != nil {
		t.Fatalf("write part1: %v", err)
	}
	time.Sleep(15 * time.Millisecond)
	if _, err := conn.Write(hello[250:]); err != nil {
		t.Fatalf("write part2: %v", err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}

	resp, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(resp) != "HTTP/1.1 204 No Content\r\n\r\n" {
		t.Fatalf("unexpected response %q", string(resp))
	}

	mu.Lock()
	defer mu.Unlock()
	if gotTargetHost != "www.google.com" || gotTargetPort != 443 {
		t.Fatalf("SOCKS5 target = %s:%d, want www.google.com:443", gotTargetHost, gotTargetPort)
	}
	if !bytes.Equal(gotClientData, hello) {
		t.Fatalf("proxied payload mismatch: got %d bytes, want %d bytes", len(gotClientData), len(hello))
	}
	if eng.Stats().TotalProxy != 1 {
		t.Fatalf("TotalProxy = %d, want 1", eng.Stats().TotalProxy)
	}
}

func TestNetstackE2E_UDPPort53Hijack(t *testing.T) {
	eng := NewEngine(Config{EnableNRPT: false})
	eng.UpdatePolicy(&PolicySnapshot{
		Mode:            "wired",
		DirectByDefault: true,
	})

	cliStack, cleanup := newTestNetstackPair(t, eng)
	defer cleanup()

	udpConn, err := gonet.DialUDP(cliStack, nil, &tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte{8, 8, 8, 8}),
		Port: 53,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("gonet.DialUDP failed: %v", err)
	}
	defer udpConn.Close()
	_ = udpConn.SetDeadline(time.Now().Add(3 * time.Second))

	// Query the built-in healthcheck domain so the test needs zero external network.
	q := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 0xBEEF, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name:  dnsmessage.MustNewName(dnsHealthcheckProbeHost),
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
		}},
	}
	wire, err := q.Pack()
	if err != nil {
		t.Fatalf("pack dns query: %v", err)
	}
	if _, err := udpConn.Write(wire); err != nil {
		t.Fatalf("write udp dns: %v", err)
	}
	buf := make([]byte, 512)
	n, err := udpConn.Read(buf)
	if err != nil {
		t.Fatalf("read udp dns reply: %v", err)
	}
	var reply dnsmessage.Message
	if err := reply.Unpack(buf[:n]); err != nil {
		t.Fatalf("unpack dns reply: %v", err)
	}
	if reply.Header.ID != 0xBEEF || !reply.Header.Response || reply.Header.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("unexpected DNS reply header: %+v", reply.Header)
	}
	if eng.Stats().TotalDNS < 1 {
		t.Fatalf("TotalDNS = %d, want >= 1", eng.Stats().TotalDNS)
	}
}

func TestNetstackE2E_TCPDirectLocalInterface(t *testing.T) {
	// Find any active non-loopback IPv4 interface so gVisor routes cleanly
	// (gVisor drops 127.0.0.0/8 martian packets on non-loopback NICs, just like Windows).
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Skipf("list interfaces: %v", err)
	}
	var bindAdapter AdapterBinding
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, aErr := ifc.Addrs()
		if aErr != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil || v4.IsLoopback() || v4.IsLinkLocalUnicast() {
				continue
			}
			addr, ok2 := netip.AddrFromSlice(v4)
			if !ok2 {
				continue
			}
			bindAdapter = AdapterBinding{
				ID:      ifc.Name,
				Name:    ifc.Name,
				Index:   uint32(ifc.Index),
				LocalIP: addr.Unmap(),
			}
			break
		}
		if bindAdapter.Valid() {
			break
		}
	}
	if !bindAdapter.Valid() {
		t.Skip("no active non-loopback IPv4 interface available")
	}

	echoLn, err := net.Listen("tcp4", net.JoinHostPort(bindAdapter.LocalIP.String(), "0"))
	if err != nil {
		t.Fatalf("listen direct echo on %s: %v", bindAdapter.LocalIP, err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, aErr := echoLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	echoPort := uint16(echoLn.Addr().(*net.TCPAddr).Port)

	eng := NewEngine(Config{EnableNRPT: false})
	eng.UpdatePolicy(&PolicySnapshot{
		Mode:            "split",
		DirectByDefault: false,
		DirectNIC:       bindAdapter,
	})

	cliStack, cleanup := newTestNetstackPair(t, eng)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := gonet.DialContextTCP(ctx, cliStack, tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4(bindAdapter.LocalIP.As4()),
		Port: echoPort,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("gonet.DialContextTCP direct failed: %v", err)
	}
	defer conn.Close()

	want := []byte("net-router direct echo ok")
	if _, err := conn.Write(want); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("echo got %q, want %q", got, want)
	}
	if eng.Stats().TotalDirect != 1 {
		t.Fatalf("TotalDirect = %d, want 1", eng.Stats().TotalDirect)
	}
}
