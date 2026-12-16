//go:build windows

package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	wintunRingCapacity   = 0x800000 // 8 MiB ring buffer for burst tolerance
	gvisorNICID          = tcpip.NICID(1)
	gvisorChannelDepth   = 8192
	gvisorTCPWndSize     = 4 << 20 // 4 MiB default window for multi-gigabit BDP
	gvisorTCPMaxInFlight = 4096
	udpIdleTimeout       = 30 * time.Second
	tcpHalfCloseTimeout  = 30 * time.Second
	maxActiveUDPSessions = 512
)

var (
	tcpCopyBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, 128*1024)
			return &b
		},
	}
	udpCopyBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, 65535)
			return &b
		},
	}
)

// Fixed deterministic GUID so Windows reuses the same NetRouter WinTUN adapter
// instead of spawning NetRouter #2, #3 on restart.
var netRouterWintunGUID = windows.GUID{
	Data1: 0x6e657472,
	Data2: 0x6f75,
	Data3: 0x7465,
	Data4: [8]byte{0x72, 0x2d, 0x67, 0x61, 0x74, 0x65, 0x77, 0x01},
}

// wintunLinkEndpoint bridges gVisor's network stack directly onto a WinTUN
// ring session with zero intermediate channel hop, zero PacketBuffer.Clone(),
// and RX checksum offload (packets arrive locally from Windows TCP/IP stack).
type wintunLinkEndpoint struct {
	session       wintun.Session
	mtu           atomic.Uint32
	closed        atomic.Bool
	txMu          sync.RWMutex
	dispatcherMu  sync.RWMutex
	dispatcher    stack.NetworkDispatcher
	onCloseAction func()
}

func newWintunLinkEndpoint(session wintun.Session, mtu uint32) *wintunLinkEndpoint {
	ep := &wintunLinkEndpoint{session: session}
	ep.mtu.Store(mtu)
	return ep
}

func (e *wintunLinkEndpoint) MTU() uint32                    { return e.mtu.Load() }
func (e *wintunLinkEndpoint) SetMTU(mtu uint32)              { e.mtu.Store(mtu) }
func (e *wintunLinkEndpoint) MaxHeaderLength() uint16        { return 0 }
func (e *wintunLinkEndpoint) LinkAddress() tcpip.LinkAddress { return "" }
func (e *wintunLinkEndpoint) SetLinkAddress(tcpip.LinkAddress) {}
func (e *wintunLinkEndpoint) Capabilities() stack.LinkEndpointCapabilities {
	return stack.CapabilityRXChecksumOffload
}
func (e *wintunLinkEndpoint) ARPHardwareType() header.ARPHardwareType { return header.ARPHardwareNone }
func (e *wintunLinkEndpoint) AddHeader(*stack.PacketBuffer)           {}
func (e *wintunLinkEndpoint) ParseHeader(*stack.PacketBuffer) bool    { return true }
func (e *wintunLinkEndpoint) Wait()                                   {}

func (e *wintunLinkEndpoint) Attach(dispatcher stack.NetworkDispatcher) {
	e.dispatcherMu.Lock()
	e.dispatcher = dispatcher
	e.dispatcherMu.Unlock()
}

func (e *wintunLinkEndpoint) IsAttached() bool {
	e.dispatcherMu.RLock()
	ok := e.dispatcher != nil
	e.dispatcherMu.RUnlock()
	return ok
}

func (e *wintunLinkEndpoint) InjectInbound(protocol tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	e.dispatcherMu.RLock()
	d := e.dispatcher
	e.dispatcherMu.RUnlock()
	if d != nil {
		d.DeliverNetworkPacket(protocol, pkt)
	}
}

func (e *wintunLinkEndpoint) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	e.txMu.RLock()
	defer e.txMu.RUnlock()
	if e.closed.Load() {
		return 0, &tcpip.ErrClosedForSend{}
	}
	sent := 0
	for _, pkt := range pkts.AsSlice() {
		totalLen := pkt.Size()
		if totalLen <= 0 {
			sent++
			continue
		}
		sendBuf, err := e.session.AllocateSendPacket(totalLen)
		if err != nil && errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			for spin := 0; spin < 4 && err != nil && errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) && !e.closed.Load(); spin++ {
				runtime.Gosched()
				sendBuf, err = e.session.AllocateSendPacket(totalLen)
			}
			if err != nil && errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) && !e.closed.Load() {
				time.Sleep(time.Millisecond)
				if !e.closed.Load() {
					sendBuf, err = e.session.AllocateSendPacket(totalLen)
				}
			}
		}
		if err != nil {
			continue
		}
		off := 0
		for _, s := range pkt.AsSlices() {
			off += copy(sendBuf[off:], s)
		}
		e.session.SendPacket(sendBuf)
		sent++
	}
	return sent, nil
}

func (e *wintunLinkEndpoint) SetOnCloseAction(fn func()) {
	e.dispatcherMu.Lock()
	e.onCloseAction = fn
	e.dispatcherMu.Unlock()
}

func (e *wintunLinkEndpoint) Close() {
	if !e.closed.CompareAndSwap(false, true) {
		return
	}
	// Wait for any in-flight WritePackets calls to finish before session.End().
	e.txMu.Lock()
	e.txMu.Unlock()
	e.dispatcherMu.Lock()
	fn := e.onCloseAction
	e.onCloseAction = nil
	e.dispatcher = nil
	e.dispatcherMu.Unlock()
	if fn != nil {
		fn()
	}
}

type tunDataPlane struct {
	adapter *wintun.Adapter
	session wintun.Session
	luid    winipcfg.LUID
	prefix  netip.Prefix
	peerIP  netip.Addr
	mtu     uint32
	ipStack *stack.Stack
	linkEP  *wintunLinkEndpoint
	onFatal func(error)
	ctx     context.Context
	cancel  context.CancelFunc
	stopEvt windows.Handle
	wg      sync.WaitGroup
	closeMu sync.Mutex
	closed  bool
}

func startTUNDataPlane(cfg Config, engine *Engine) (*tunDataPlane, error) {
	if err := ensureWintunLoaded(cfg.DataRoot); err != nil {
		return nil, err
	}
	prefix, err := netip.ParsePrefix(cfg.TunnelCIDR)
	if err != nil || !prefix.Addr().Is4() {
		return nil, fmt.Errorf("invalid tunnel CIDR %q", cfg.TunnelCIDR)
	}
	peerIP, err := netip.ParseAddr(cfg.TunnelPeer)
	if err != nil || !peerIP.Is4() {
		return nil, fmt.Errorf("invalid tunnel peer %q", cfg.TunnelPeer)
	}

	adapter, err := wintun.CreateAdapter(cfg.AdapterName, "NetRouter", &netRouterWintunGUID)
	if err != nil {
		return nil, fmt.Errorf("create WinTUN adapter %q: %w", cfg.AdapterName, err)
	}
	session, err := adapter.StartSession(wintunRingCapacity)
	if err != nil {
		_ = adapter.Close()
		return nil, fmt.Errorf("start WinTUN session: %w", err)
	}

	luid := winipcfg.LUID(adapter.LUID())
	if err = configureWinTUNInterface(luid, prefix, peerIP, uint32(cfg.MTU)); err != nil {
		session.End()
		_ = adapter.Close()
		return nil, fmt.Errorf("configure WinTUN interface: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	linkEP := newWintunLinkEndpoint(session, uint32(cfg.MTU))
	ipStack, err := buildNetstackWithEndpoint(ctx, linkEP, engine)
	if err != nil {
		cancel()
		linkEP.Close()
		session.End()
		_ = adapter.Close()
		return nil, fmt.Errorf("init netstack: %w", err)
	}

	stopEvt, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		cancel()
		linkEP.Close()
		ipStack.Close()
		session.End()
		_ = adapter.Close()
		return nil, fmt.Errorf("create stop event: %w", err)
	}

	dp := &tunDataPlane{
		adapter: adapter,
		session: session,
		luid:    luid,
		prefix:  prefix,
		peerIP:  peerIP,
		mtu:     uint32(cfg.MTU),
		ipStack: ipStack,
		linkEP:  linkEP,
		onFatal: engine.handleFatalDataPlaneError,
		ctx:     ctx,
		cancel:  cancel,
		stopEvt: stopEvt,
	}

	dp.wg.Add(1)
	go dp.pumpInbound()
	return dp, nil
}

func configureWinTUNInterface(luid winipcfg.LUID, prefix netip.Prefix, peerIP netip.Addr, mtu uint32) error {
	if err := luid.SetIPAddressesForFamily(windows.AF_INET, []netip.Prefix{prefix}); err != nil {
		return fmt.Errorf("set IPv4 address: %w", err)
	}
	if err := luid.SetDNS(windows.AF_INET, []netip.Addr{peerIP}, nil); err != nil {
		return fmt.Errorf("set IPv4 DNS: %w", err)
	}
	ipif, err := luid.IPInterface(windows.AF_INET)
	if err != nil {
		return fmt.Errorf("query IPv4 interface: %w", err)
	}
	ipif.UseAutomaticMetric = false
	ipif.Metric = 1
	if mtu >= 1280 {
		ipif.NLMTU = mtu
	}
	if err := ipif.Set(); err != nil {
		return fmt.Errorf("set IPv4 interface metric/MTU: %w", err)
	}
	// Two /1 routes strictly beat any proxy TUN's 0.0.0.0/0 default route by
	// longest-prefix match while preserving all more-specific LAN/VPN routes.
	routes := []*winipcfg.RouteData{
		{Destination: netip.MustParsePrefix("0.0.0.0/1"), NextHop: peerIP, Metric: 0},
		{Destination: netip.MustParsePrefix("128.0.0.0/1"), NextHop: peerIP, Metric: 0},
	}
	if err := luid.AddRoutes(routes); err != nil {
		return fmt.Errorf("install /1 priority routes: %w", err)
	}
	return nil
}

func buildNetstack(ctx context.Context, mtu uint32, engine *Engine) (*stack.Stack, *channel.Endpoint, error) {
	linkEP := channel.New(gvisorChannelDepth, mtu, "")
	s, err := buildNetstackWithEndpoint(ctx, linkEP, engine)
	if err != nil {
		linkEP.Close()
		return nil, nil, err
	}
	return s, linkEP, nil
}

func buildNetstackWithEndpoint(ctx context.Context, linkEP stack.LinkEndpoint, engine *Engine) (*stack.Stack, error) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	if err := s.CreateNIC(gvisorNICID, linkEP); err != nil {
		return nil, errors.New(err.String())
	}
	if err := s.SetPromiscuousMode(gvisorNICID, true); err != nil {
		return nil, errors.New(err.String())
	}
	if err := s.SetSpoofing(gvisorNICID, true); err != nil {
		return nil, errors.New(err.String())
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: gvisorNICID},
	})

	// High-throughput TCP tuning: CUBIC congestion control, SACK, receive buffer
	// auto-tuning (4 MiB default / 16 MiB max), and disabled delayed ACK.
	sack := tcpip.TCPSACKEnabled(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	delayedACK := tcpip.TCPDelayedACKEnabled(false)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &delayedACK)
	cc := tcpip.CongestionControlOption("cubic")
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &cc)
	moderate := tcpip.TCPModerateReceiveBufferOption(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &moderate)
	rcvBuf := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4096, Default: gvisorTCPWndSize, Max: 16 << 20}
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &rcvBuf)
	sndBuf := tcpip.TCPSendBufferSizeRangeOption{Min: 4096, Default: gvisorTCPWndSize, Max: 16 << 20}
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sndBuf)

	// gVisor's tcp.Forwarder already invokes this callback in its own goroutine.
	tcpFwd := tcp.NewForwarder(s, gvisorTCPWndSize, gvisorTCPMaxInFlight, func(r *tcp.ForwarderRequest) {
		engine.handleTUNForwardTCP(ctx, r)
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	// CreateEndpoint MUST execute synchronously inside the UDP forwarder callback
	// so packets 2..N of an initial burst match the registered 4-tuple endpoint.
	// Port-53 DNS bursts have their own dedicated atomic cap (256) so they stay
	// strictly bounded without starving QUIC/game UDP sessions.
	const maxActiveDNSTUNSessions = 256
	udpFwd := udp.NewForwarder(s, func(r *udp.ForwarderRequest) bool {
		id := r.ID()
		isDNS := id.Local.Port() == 53
		if isDNS {
			if engine.activeDNSTUN.Add(1) > maxActiveDNSTUNSessions {
				engine.activeDNSTUN.Add(-1)
				return false
			}
		} else {
			if engine.activeUDP.Add(1) > maxActiveUDPSessions {
				engine.activeUDP.Add(-1)
				return false
			}
		}
		var wq waiter.Queue
		ep, tcpErr := r.CreateEndpoint(&wq)
		if tcpErr != nil {
			if isDNS {
				engine.activeDNSTUN.Add(-1)
			} else {
				engine.activeUDP.Add(-1)
			}
			return false
		}
		go engine.handleTUNForwardUDP(ctx, id, ep, &wq, !isDNS)
		return true
	})
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	return s, nil
}

func (dp *tunDataPlane) LUID() uint64 {
	return uint64(dp.luid)
}

func (dp *tunDataPlane) RepairRoutes() error {
	dp.closeMu.Lock()
	closed := dp.closed
	dp.closeMu.Unlock()
	if closed {
		return nil
	}
	return configureWinTUNInterface(dp.luid, dp.prefix, dp.peerIP, dp.mtu)
}

func (dp *tunDataPlane) pumpInbound() {
	defer dp.wg.Done()
	readEvt := dp.session.ReadWaitEvent()
	handles := []windows.Handle{readEvt, dp.stopEvt}
	consecutiveErrs := 0
	for iter := 0; ; iter++ {
		if (iter&63) == 0 && dp.ctx.Err() != nil {
			return
		}
		pkt, err := dp.session.ReceivePacket()
		if err != nil {
			if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
				consecutiveErrs = 0
				res, _ := windows.WaitForMultipleObjects(handles, false, 200)
				if res == windows.WAIT_OBJECT_0+1 || dp.ctx.Err() != nil {
					return
				}
				continue
			}
			if dp.ctx.Err() != nil {
				return
			}
			consecutiveErrs++
			if consecutiveErrs < 5 {
				time.Sleep(20 * time.Millisecond)
				continue
			}
			if dp.onFatal != nil {
				go dp.onFatal(err)
			}
			return
		}
		consecutiveErrs = 0
		if len(pkt) >= 20 && (pkt[0]>>4) == 4 {
			// Single copy directly from WinTUN ring into gVisor PacketBuffer before release.
			payload := buffer.MakeWithData(pkt)
			dp.session.ReleaseReceivePacket(pkt)
			pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: payload,
			})
			dp.linkEP.InjectInbound(header.IPv4ProtocolNumber, pb)
			pb.DecRef()
		} else {
			dp.session.ReleaseReceivePacket(pkt)
		}
	}
}

func (dp *tunDataPlane) Close() {
	dp.closeMu.Lock()
	if dp.closed {
		dp.closeMu.Unlock()
		return
	}
	dp.closed = true
	dp.closeMu.Unlock()

	dp.cancel()
	if dp.stopEvt != 0 {
		_ = windows.SetEvent(dp.stopEvt)
	}
	if dp.linkEP != nil {
		dp.linkEP.Close()
	}
	if dp.ipStack != nil {
		dp.ipStack.Close()
	}
	// CRITICAL: Wait for inbound pump (and linkEP txMu drain above) BEFORE ending
	// the WinTUN session so WintunEndSession never frees ring memory in active use.
	dp.wg.Wait()
	dp.session.End()
	_ = dp.adapter.Close()
	if dp.stopEvt != 0 {
		_ = windows.CloseHandle(dp.stopEvt)
	}
}

func (e *Engine) handleTUNForwardTCP(ctx context.Context, r *tcp.ForwarderRequest) {
	id := r.ID()
	srcIP := id.Remote.Addr().Unmap()
	dstIP := id.Local.Addr().Unmap()
	srcPort := id.Remote.Port()
	dstPort := id.Local.Port()

	var wq waiter.Queue
	ep, tcpErr := r.CreateEndpoint(&wq)
	if tcpErr != nil {
		r.Complete(true)
		return
	}
	r.Complete(false)
	clientConn := gonet.NewTCPConn(&wq, ep)
	var clientConnWrapped net.Conn = clientConn
	defer func() { _ = clientConnWrapped.Close() }()

	e.activeTCP.Add(1)
	defer e.activeTCP.Add(-1)

	proc, _ := LookupTCPProcess4Tuple(srcIP, srcPort, dstIP, dstPort)

	// Hijack TCP port 53 directly into Net Router's built-in DNS engine (bounded by DNSResolver.sem).
	if dstPort == 53 && e.dns != nil {
		if !e.dns.TryAcquireSlot() {
			ep.Abort()
			return
		}
		defer e.dns.ReleaseSlot()
		serveTCPDNSLoop(ctx, clientConn, e.dns, proc)
		return
	}

	snap := e.Policy()
	req := FlowRequest{
		Proto:       "tcp",
		SrcIP:       srcIP,
		SrcPort:     srcPort,
		DstIP:       dstIP,
		DstPort:     dstPort,
		ProcessName: proc.Name,
		ProcessPath: proc.Path,
		PID:         proc.PID,
	}

	// Dynamic anti-loop refresh in case the upstream proxy core restarted with a new PID.
	if proc.PID != 0 && snap != nil && snap.UpstreamProxyPort > 0 && !snap.UpstreamProxyPIDs[proc.PID] {
		if e.isDynamicProxyPID(snap.UpstreamProxyPort, proc.PID) {
			req.IsDynamicProxy = true
		}
	}

	var (
		dec    Decision
		domain string
	)
	if earlyDec, matched := DecideEarlyProcess(snap, req); matched {
		dec = earlyDec
		// Even for explicit Program proxy rules, supply the resolved domain (or
		// SNI/Host if unknown/shared-CDN) so the upstream proxy sees the real host.
		if dec.Action == ActionProxy {
			var collided bool
			domain, collided = e.ipCache.LookupWithCollision(dstIP)
			if (domain == "" || collided) && shouldSniffTCPFlow(dstIP, dstPort) {
				sniffed, wrappedConn, sniffErr := sniffTCPDomainChecked(clientConn, dstPort)
				if sniffErr != nil {
					return
				}
				if sniffed != "" {
					domain = sniffed
				}
				clientConnWrapped = wrappedConn
			}
		}
	} else {
		var collided bool
		domain, collided = e.ipCache.LookupWithCollision(dstIP)
		// Sniff TLS/HTTP payload when domain is unknown OR multiple domains share
		// the same CDN IP (collided), including in direct-by-default mode when
		// domain RouteRules exist (e.g. VPN / secondary NIC domain rules).
		if (domain == "" || collided) && snap != nil && ((!snap.DirectByDefault && hasProxyUpstream(snap)) || len(snap.routeDomainIndex) > 0) && shouldSniffTCPFlow(dstIP, dstPort) {
			sniffed, wrappedConn, sniffErr := sniffTCPDomainChecked(clientConn, dstPort)
			if sniffErr != nil {
				return
			}
			if sniffed != "" {
				domain = sniffed
			}
			clientConnWrapped = wrappedConn
		}
		req.Domain = domain
		dec = DecideAfterEarlyProcess(snap, req)
	}
	e.recordDecisionMetric(dec)

	var upstream net.Conn
	var err error
	switch dec.Action {
	case ActionProxy:
		targetHost := dstIP.String()
		if domain != "" {
			targetHost = domain
		}
		if dec.UpstreamProxy != "" {
			t1Ctx, t1Cancel := context.WithTimeout(ctx, 5*time.Second)
			upstream, err = DialUpstreamProxyTCPBound(t1Ctx, dec.UpstreamProxy, dec.Adapter, targetHost, dstPort)
			t1Cancel()
		}
		// Only fall back to Tier-2 Proxy TUN when Tier-1 isn't configured or the
		// upstream proxy itself is unreachable — never double-timeout on remote target refusal.
		if (dec.UpstreamProxy == "" || (err != nil && !errors.Is(err, errProxyRemoteConnect))) && dec.ProxyTUNAdapter.Valid() {
			// Portless proxy fallback: bind socket directly to the external
			// proxy TUN adapter via IP_UNICAST_IF so packets enter the proxy
			// client's TUN cleanly without needing a local SOCKS5 port.
			t2Ctx, t2Cancel := context.WithTimeout(ctx, 5*time.Second)
			tunConn, tunErr := DialBoundTCP(t2Ctx, dec.ProxyTUNAdapter, netip.AddrPortFrom(dstIP, dstPort).String())
			t2Cancel()
			if tunErr == nil {
				upstream, err = tunConn, nil
			} else if err == nil {
				err = tunErr
			}
		}
	case ActionDirect:
		dCtx, dCancel := context.WithTimeout(ctx, 8*time.Second)
		upstream, err = DialBoundTCP(dCtx, dec.Adapter, netip.AddrPortFrom(dstIP, dstPort).String())
		dCancel()
	default:
		ep.Abort()
		return
	}
	if err != nil {
		e.logErrorThrottled(fmt.Sprintf("TCP 转发失败 action=%s target=%s(%s):%d adapter=%s proxy=%s err=%v", dec.Action, domain, dstIP, dstPort, dec.Adapter.Name, dec.UpstreamProxy, err))
		ep.Abort()
		return
	}
	defer upstream.Close()
	if tc, ok := upstream.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	relayBidirectional(ctx, clientConnWrapped, upstream)
}

func shouldSniffTCPFlow(dstIP netip.Addr, dstPort uint16) bool {
	if !dstIP.IsValid() || dstIP.IsPrivate() || cgnatSharedPrefix.Contains(dstIP) || dstIP.IsLoopback() || dstIP.IsLinkLocalUnicast() {
		return false
	}
	switch dstPort {
	case 80, 443, 8080, 8443, 8000, 8888:
		return true
	default:
		return false
	}
}

func (e *Engine) handleTUNForwardUDP(ctx context.Context, id stack.TransportEndpointID, ep tcpip.Endpoint, wq *waiter.Queue, counted bool) {
	if counted {
		defer e.activeUDP.Add(-1)
	} else {
		defer e.activeDNSTUN.Add(-1)
	}

	clientConn := gonet.NewUDPConn(wq, ep)
	defer clientConn.Close()

	srcIP := id.Remote.Addr().Unmap()
	dstIP := id.Local.Addr().Unmap()
	srcPort := id.Remote.Port()
	dstPort := id.Local.Port()

	proc, _ := LookupUDPProcess(srcIP, srcPort)

	// Hijack all UDP port 53 packets in an idle loop so reused UDP DNS
	// sockets (e.g. A + AAAA bursts or long-lived resolvers) never drop queries.
	if dstPort == 53 && e.dns != nil {
		bufPtr := udpCopyBufPool.Get().(*[]byte)
		buf := *bufPtr
		defer udpCopyBufPool.Put(bufPtr)
		for ctx.Err() == nil {
			_ = clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, readErr := clientConn.Read(buf)
			if readErr != nil || n == 0 {
				return
			}
			var resp []byte
			if e.dns.TryAcquireSlot() {
				qCtx, cancel := context.WithTimeout(ctx, defaultDNSTimeout)
				resp = e.dns.HandleQuery(qCtx, buf[:n], proc)
				cancel()
				e.dns.ReleaseSlot()
			} else {
				resp = buildDNSErrorReply(buf[:n], dnsmessage.RCodeServerFailure)
			}
			if len(resp) > 0 {
				if _, wErr := clientConn.Write(resp); wErr != nil {
					return
				}
			}
		}
		return
	}

	domain := e.ipCache.Lookup(dstIP)
	snap := e.Policy()
	req := FlowRequest{
		Proto:       "udp",
		SrcIP:       srcIP,
		SrcPort:     srcPort,
		DstIP:       dstIP,
		DstPort:     dstPort,
		Domain:      domain,
		ProcessName: proc.Name,
		ProcessPath: proc.Path,
		PID:         proc.PID,
	}
	if proc.PID != 0 && snap != nil && snap.UpstreamProxyPort > 0 && !snap.UpstreamProxyPIDs[proc.PID] {
		if e.isDynamicProxyPID(snap.UpstreamProxyPort, proc.PID) {
			req.IsDynamicProxy = true
		}
	}
	dec := Decide(snap, req)
	e.recordDecisionMetric(dec)

	switch dec.Action {
	case ActionProxy:
		var sess *SOCKS5UDPSession
		var sErr error
		if dec.UpstreamProxy != "" {
			dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			sess, sErr = OpenSOCKS5UDPBound(dialCtx, dec.UpstreamProxy, dec.Adapter)
			cancel()
		}
		if sess != nil && sErr == nil {
			defer sess.Close()
			targetHost := dstIP.String()
			if domain != "" {
				targetHost = domain
			}
			relayUDPSOCKS5(ctx, clientConn, sess, targetHost, dstPort)
		} else if dec.ProxyTUNAdapter.Valid() {
			dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			upstream, uErr := DialBoundUDP(dialCtx, dec.ProxyTUNAdapter, netip.AddrPortFrom(dstIP, dstPort).String())
			cancel()
			if uErr != nil {
				return
			}
			defer upstream.Close()
			relayUDPDirect(ctx, clientConn, upstream)
		}

	case ActionDirect:
		dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		upstream, uErr := DialBoundUDP(dialCtx, dec.Adapter, netip.AddrPortFrom(dstIP, dstPort).String())
		cancel()
		if uErr != nil {
			return
		}
		defer upstream.Close()
		relayUDPDirect(ctx, clientConn, upstream)
	}
}

func copyLoopPooled(dst, src net.Conn, buf []byte) error {
	for {
		n, rErr := src.Read(buf)
		if n > 0 {
			written := 0
			for written < n {
				w, wErr := dst.Write(buf[written:n])
				written += w
				if wErr != nil {
					return wErr
				}
				if w == 0 {
					return io.ErrShortWrite
				}
			}
		}
		if rErr != nil {
			if errors.Is(rErr, io.EOF) {
				return nil
			}
			return rErr
		}
	}
}

func relayBidirectional(ctx context.Context, a, b net.Conn) {
	stopCancel := context.AfterFunc(ctx, func() {
		_ = a.SetDeadline(time.Now())
		_ = b.SetDeadline(time.Now())
	})
	defer stopCancel()

	copySide := func(dst, src net.Conn) {
		bufPtr := tcpCopyBufPool.Get().(*[]byte)
		buf := *bufPtr
		defer tcpCopyBufPool.Put(bufPtr)

		// Direct Read/Write loop bypasses *net.TCPConn.ReadFrom (which ignores
		// io.CopyBuffer's pooled buffer and allocates a fresh 32 KiB slice per conn).
		err := copyLoopPooled(dst, src, buf)
		if err != nil || ctx.Err() != nil {
			// On abnormal error or cancellation, unblock the reverse direction immediately.
			_ = dst.SetDeadline(time.Now())
			_ = src.SetDeadline(time.Now())
			return
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			if cwErr := cw.CloseWrite(); cwErr == nil {
				if ctx.Err() != nil {
					_ = dst.SetDeadline(time.Now())
					return
				}
				// Bound half-closed connections so stale peers cannot pin goroutines forever.
				_ = dst.SetReadDeadline(time.Now().Add(tcpHalfCloseTimeout))
				return
			} else if !errors.Is(cwErr, errors.ErrUnsupported) {
				_ = dst.SetDeadline(time.Now())
				return
			}
		}
		if ctx.Err() != nil {
			_ = dst.SetDeadline(time.Now())
			return
		}
		_ = dst.SetReadDeadline(time.Now().Add(5 * time.Second))
	}
	// Run one direction on the caller goroutine: 2 goroutines total, 0 watcher goroutines.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		copySide(a, b)
	}()
	copySide(b, a)
	wg.Wait()
}

func relayUDPDirect(ctx context.Context, client, upstream net.Conn) {
	var lastActivity atomic.Int64
	nowNS := time.Now().UnixNano()
	lastActivity.Store(nowNS)

	var closeOnce sync.Once
	teardown := func() {
		closeOnce.Do(func() {
			_ = client.SetDeadline(time.Now())
			_ = upstream.SetDeadline(time.Now())
			_ = upstream.Close()
		})
	}
	stopCancel := context.AfterFunc(ctx, teardown)
	defer stopCancel()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer teardown()
		bufPtr := udpCopyBufPool.Get().(*[]byte)
		buf := *bufPtr
		defer udpCopyBufPool.Put(bufPtr)
		var lastDeadlineNS int64
		for {
			curNS := time.Now().UnixNano()
			if curNS-lastDeadlineNS > int64(time.Second) {
				_ = upstream.SetReadDeadline(time.Unix(0, curNS).Add(5 * time.Second))
				lastDeadlineNS = curNS
			}
			n, err := upstream.Read(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() &&
					time.Since(time.Unix(0, lastActivity.Load())) < udpIdleTimeout && ctx.Err() == nil {
					lastDeadlineNS = 0
					continue
				}
				return
			}
			lastActivity.Store(time.Now().UnixNano())
			if _, wErr := client.Write(buf[:n]); wErr != nil {
				return
			}
		}
	}()

	bufPtr := udpCopyBufPool.Get().(*[]byte)
	buf := *bufPtr
	defer udpCopyBufPool.Put(bufPtr)
	var lastDeadlineNS int64
	for {
		if ctx.Err() != nil {
			break
		}
		curNS := time.Now().UnixNano()
		if curNS-lastDeadlineNS > int64(time.Second) {
			_ = client.SetReadDeadline(time.Unix(0, curNS).Add(5 * time.Second))
			lastDeadlineNS = curNS
		}
		n, err := client.Read(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() &&
				time.Since(time.Unix(0, lastActivity.Load())) < udpIdleTimeout && ctx.Err() == nil {
				lastDeadlineNS = 0
				continue
			}
			break
		}
		lastActivity.Store(time.Now().UnixNano())
		if _, wErr := upstream.Write(buf[:n]); wErr != nil {
			break
		}
	}
	teardown()
	wg.Wait()
}

func relayUDPSOCKS5(ctx context.Context, client net.Conn, sess *SOCKS5UDPSession, dstHost string, dstPort uint16) {
	hdr, hdrErr := EncodeSOCKS5UDPHeader(dstHost, dstPort)
	if hdrErr != nil {
		return
	}
	hdrLen := len(hdr)

	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())

	var closeOnce sync.Once
	teardown := func() {
		closeOnce.Do(func() {
			_ = client.SetDeadline(time.Now())
			_ = sess.Close()
		})
	}
	stopCancel := context.AfterFunc(ctx, teardown)
	defer stopCancel()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer teardown()
		bufPtr := udpCopyBufPool.Get().(*[]byte)
		buf := *bufPtr
		defer udpCopyBufPool.Put(bufPtr)
		for {
			_, _, payload, err := sess.ReadFromAmortized(buf, 5*time.Second)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() &&
					time.Since(time.Unix(0, lastActivity.Load())) < udpIdleTimeout && ctx.Err() == nil {
					sess.ResetReadDeadlineCache()
					continue
				}
				return
			}
			lastActivity.Store(time.Now().UnixNano())
			if _, wErr := client.Write(payload); wErr != nil {
				return
			}
		}
	}()

	bufPtr := udpCopyBufPool.Get().(*[]byte)
	buf := *bufPtr
	defer udpCopyBufPool.Put(bufPtr)
	var lastDeadlineNS int64
	for {
		if ctx.Err() != nil {
			break
		}
		curNS := time.Now().UnixNano()
		if curNS-lastDeadlineNS > int64(time.Second) {
			_ = client.SetReadDeadline(time.Unix(0, curNS).Add(5 * time.Second))
			lastDeadlineNS = curNS
		}
		// Read directly after the pre-encoded SOCKS5 UDP header for 0-alloc, 0-copy send.
		n, err := client.Read(buf[hdrLen:])
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() &&
				time.Since(time.Unix(0, lastActivity.Load())) < udpIdleTimeout && ctx.Err() == nil {
				lastDeadlineNS = 0
				continue
			}
			break
		}
		lastActivity.Store(time.Now().UnixNano())
		copy(buf[:hdrLen], hdr)
		if wErr := sess.SendRaw(buf[:hdrLen+n]); wErr != nil {
			break
		}
	}
	teardown()
	wg.Wait()
}
