package gateway

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	defaultDNSTimeout     = 4 * time.Second
	perServerDNSTimeout   = 2500 * time.Millisecond
	hedgeDNSDelay         = 150 * time.Millisecond
	deadServerBackoff     = 60 * time.Second
	maxDNSCacheItems      = 4096
	maxConcurrentDNSQuery = 128
	dnsTypeHTTPS          = dnsmessage.Type(65)
)

var defaultBenchmarkFakeNet = netip.MustParsePrefix("198.18.0.0/15")

type dnsCacheKey struct {
	name  string
	qtype dnsmessage.Type
}

type dnsCacheEntry struct {
	wire       []byte
	cachedAt   time.Time
	expires    time.Time
	ttlOffsets []int
}

type dohClientKey struct {
	id       string
	index    uint32
	ip       netip.Addr
	endpoint string
}

type dnsInflightCall struct {
	done chan struct{}
	resp []byte
}

// DNSResolver is Net Router's built-in rule-aware real-IP DNS engine.
// It serves both the loopback NRPT listener (127.0.0.53:53) and port-53
// packets captured by Net Router's WinTUN interface.
// Supports bound DoH (https://), bound DoT (tls://), bound UDP/TCP (:53),
// and SOCKS5 TCP DNS so it works seamlessly even when a third-party proxy
// client installs a WFP port-53 blocker.
type DNSResolver struct {
	getPolicy      func() *PolicySnapshot
	isDynamicProxy func(port uint16, pid uint32) bool
	ipCache        *IPDomainCache
	logFunc        func(string)

	policyEpoch atomic.Uint64

	cacheMu sync.RWMutex
	cache   map[dnsCacheKey]dnsCacheEntry

	inflightMu sync.Mutex
	inflight   map[dnsCacheKey]*dnsInflightCall

	deadMu      sync.RWMutex
	deadServers map[string]time.Time
	slowStrikes map[string]int

	dohMu      sync.RWMutex
	dohClients map[dohClientKey]*http.Client

	sem chan struct{}

	totalQueries atomic.Uint64

	mu        sync.Mutex
	udpConn   *net.UDPConn
	tcpListen *net.TCPListener
	rootCtx   context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
}

func NewDNSResolver(getPolicy func() *PolicySnapshot, ipCache *IPDomainCache, logFunc func(string)) *DNSResolver {
	return &DNSResolver{
		getPolicy:   getPolicy,
		ipCache:     ipCache,
		logFunc:     logFunc,
		cache:       make(map[dnsCacheKey]dnsCacheEntry, 256),
		inflight:    make(map[dnsCacheKey]*dnsInflightCall, 32),
		deadServers: make(map[string]time.Time, 16),
		slowStrikes: make(map[string]int, 16),
		dohClients:  make(map[dohClientKey]*http.Client, 4),
		sem:         make(chan struct{}, maxConcurrentDNSQuery),
		rootCtx:     context.Background(),
	}
}

func (r *DNSResolver) rootContext() context.Context {
	r.mu.Lock()
	ctx := r.rootCtx
	r.mu.Unlock()
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func (r *DNSResolver) SetDynamicProxyChecker(fn func(port uint16, pid uint32) bool) {
	r.isDynamicProxy = fn
}

func (r *DNSResolver) StartLoopback(listenIP string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.udpConn != nil {
		return nil
	}
	addr := net.JoinHostPort(strings.TrimSpace(listenIP), "53")
	udpAddr, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		return err
	}
	udpConn, err := net.ListenUDP("udp4", udpAddr)
	if err != nil {
		return fmt.Errorf("listen gateway DNS UDP %s: %w", addr, err)
	}
	_ = udpConn.SetReadBuffer(1 << 20)
	tcpAddr, err := net.ResolveTCPAddr("tcp4", addr)
	if err != nil {
		udpConn.Close()
		return err
	}
	tcpListen, err := net.ListenTCP("tcp4", tcpAddr)
	if err != nil {
		udpConn.Close()
		return fmt.Errorf("listen gateway DNS TCP %s: %w", addr, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r.udpConn = udpConn
	r.tcpListen = tcpListen
	r.rootCtx = ctx
	r.cancel = cancel

	r.wg.Add(2)
	go r.serveUDP(ctx, udpConn)
	go r.serveTCP(ctx, tcpListen)
	return nil
}

func (r *DNSResolver) Close() {
	r.mu.Lock()
	cancel := r.cancel
	udpConn := r.udpConn
	tcpListen := r.tcpListen
	r.cancel = nil
	r.rootCtx = context.Background()
	r.udpConn = nil
	r.tcpListen = nil
	r.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if udpConn != nil {
		_ = udpConn.Close()
	}
	if tcpListen != nil {
		_ = tcpListen.Close()
	}
	r.wg.Wait()
	r.closeDoHClients()
}

func (r *DNSResolver) closeDoHClients() {
	r.dohMu.Lock()
	defer r.dohMu.Unlock()
	for k, c := range r.dohClients {
		c.CloseIdleConnections()
		delete(r.dohClients, k)
	}
}

func (r *DNSResolver) TotalQueries() uint64 {
	return r.totalQueries.Load()
}

// TryAcquireSlot reserves one slot in the resolver's concurrency semaphore without blocking.
func (r *DNSResolver) TryAcquireSlot() bool {
	select {
	case r.sem <- struct{}{}:
		return true
	default:
		return false
	}
}

// ReleaseSlot releases a slot previously acquired with TryAcquireSlot.
func (r *DNSResolver) ReleaseSlot() {
	<-r.sem
}

func (r *DNSResolver) FlushCache() {
	r.FlushCachePreserveDoH(true)
}

func (r *DNSResolver) FlushCachePreserveDoH(resetDoH bool) {
	r.policyEpoch.Add(1)
	r.cacheMu.Lock()
	r.cache = make(map[dnsCacheKey]dnsCacheEntry, 256)
	r.cacheMu.Unlock()
	r.deadMu.Lock()
	r.deadServers = make(map[string]time.Time, 16)
	r.slowStrikes = make(map[string]int, 16)
	r.deadMu.Unlock()
	if resetDoH {
		r.closeDoHClients()
	}
}

func (r *DNSResolver) serveUDP(ctx context.Context, conn *net.UDPConn) {
	defer r.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, peer, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		req := append([]byte(nil), buf[:n]...)
		select {
		case r.sem <- struct{}{}:
		default:
			if failResp := buildDNSErrorReply(req, dnsmessage.RCodeServerFailure); len(failResp) > 0 {
				_, _ = conn.WriteToUDP(failResp, peer)
			}
			continue
		}
		r.wg.Add(1)
		go func(payload []byte, remote *net.UDPAddr) {
			defer r.wg.Done()
			defer func() { <-r.sem }()
			var proc ProcessInfo
			if remote != nil && remote.Port > 0 && remote.Port <= 65535 {
				if ip, ok := netip.AddrFromSlice(remote.IP); ok {
					if p, ok2 := LookupUDPProcess(ip.Unmap(), uint16(remote.Port)); ok2 && !strings.EqualFold(p.Name, "svchost.exe") {
						proc = p
					}
				}
			}
			qCtx, cancel := context.WithTimeout(ctx, defaultDNSTimeout)
			defer cancel()
			resp := r.HandleQuery(qCtx, payload, proc)
			if len(resp) > 0 {
				_, _ = conn.WriteToUDP(resp, remote)
			}
		}(req, peer)
	}
}

func (r *DNSResolver) serveTCP(ctx context.Context, ln *net.TCPListener) {
	defer r.wg.Done()
	for {
		conn, err := ln.AcceptTCP()
		if err != nil {
			return
		}
		select {
		case r.sem <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		r.wg.Add(1)
		go func(c *net.TCPConn) {
			defer r.wg.Done()
			defer func() { <-r.sem }()
			defer c.Close()
			var proc ProcessInfo
			if remote, ok := c.RemoteAddr().(*net.TCPAddr); ok && remote != nil && remote.Port > 0 && remote.Port <= 65535 {
				if ip, ok2 := netip.AddrFromSlice(remote.IP); ok2 {
					if p, ok3 := LookupTCPProcess(ip.Unmap(), uint16(remote.Port)); ok3 && !strings.EqualFold(p.Name, "svchost.exe") {
						proc = p
					}
				}
			}
			serveTCPDNSLoop(ctx, c, r, proc)
		}(conn)
	}
}

// serveTCPDNSLoop serves RFC 7766 multi-query TCP DNS connections cleanly until
// EOF or short idle deadline.
func serveTCPDNSLoop(ctx context.Context, conn net.Conn, resolver *DNSResolver, proc ProcessInfo) {
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancel()
	var lenBuf [2]byte
	for ctx.Err() == nil {
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if msgLen <= 0 || msgLen > 65535 {
			return
		}
		req := make([]byte, msgLen)
		if _, err := io.ReadFull(conn, req); err != nil {
			return
		}
		qCtx, cancel := context.WithTimeout(ctx, defaultDNSTimeout)
		resp := resolver.HandleQuery(qCtx, req, proc)
		cancel()
		if len(resp) == 0 {
			return
		}
		_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
		frame := make([]byte, 2+len(resp))
		binary.BigEndian.PutUint16(frame[:2], uint16(len(resp)))
		copy(frame[2:], resp)
		if _, err := conn.Write(frame); err != nil {
			return
		}
	}
}

// parseDNSQuestionFast extracts transaction ID, normalized lowercase QNAME,
// QTYPE, and whether the query carries mixed-case letters or EDNS0 directly
// from raw DNS wire bytes without allocating a dnsmessage.Message struct.
func parseDNSQuestionFast(wire []byte) (id uint16, domain string, qtype dnsmessage.Type, hasUpper bool, hasEDNS bool, ok bool) {
	if len(wire) < 17 {
		return 0, "", 0, false, false, false
	}
	qdCount := binary.BigEndian.Uint16(wire[4:6])
	if qdCount == 0 {
		return 0, "", 0, false, false, false
	}
	id = binary.BigEndian.Uint16(wire[0:2])
	hasEDNS = binary.BigEndian.Uint16(wire[10:12]) > 0 // ARCOUNT > 0 (OPT record)

	var nameBuf [256]byte
	nLen := 0
	pos := 12
	for pos < len(wire) {
		l := int(wire[pos])
		pos++
		if l == 0 {
			break
		}
		if (l&0xC0) != 0 || pos+l > len(wire) || nLen+l+1 > len(nameBuf) {
			return 0, "", 0, false, false, false
		}
		if nLen > 0 {
			nameBuf[nLen] = '.'
			nLen++
		}
		for i := 0; i < l; i++ {
			c := wire[pos+i]
			if c >= 'A' && c <= 'Z' {
				hasUpper = true
				c += 'a' - 'A'
			}
			nameBuf[nLen] = c
			nLen++
		}
		pos += l
	}
	if pos+4 > len(wire) || nLen == 0 {
		return 0, "", 0, false, false, false
	}
	qtype = dnsmessage.Type(binary.BigEndian.Uint16(wire[pos : pos+2]))
	return id, string(nameBuf[:nLen]), qtype, hasUpper, hasEDNS, true
}

// buildFastEmptySuccessWire builds a minimal zero-answer NOERROR response directly
// from the wire question without dnsmessage unpack/pack allocations.
func buildFastEmptySuccessWire(wire []byte) []byte {
	if len(wire) < 17 {
		return nil
	}
	pos := 12
	for pos < len(wire) {
		l := int(wire[pos])
		pos++
		if l == 0 {
			break
		}
		if (l&0xC0) != 0 || pos+l > len(wire) {
			return nil
		}
		pos += l
	}
	qEnd := pos + 4
	if qEnd > len(wire) {
		return nil
	}
	out := make([]byte, qEnd)
	copy(out, wire[:qEnd])
	// QR=1, Opcode=0, AA=0, TC=0, RD=preserve, RA=1, RCODE=0
	rd := wire[2] & 0x01
	out[2] = 0x80 | rd
	out[3] = 0x80
	binary.BigEndian.PutUint16(out[4:6], 1)  // QDCOUNT = 1
	binary.BigEndian.PutUint16(out[6:8], 0)  // ANCOUNT = 0
	binary.BigEndian.PutUint16(out[8:10], 0) // NSCOUNT = 0
	binary.BigEndian.PutUint16(out[10:12], 0)
	return out
}

func (r *DNSResolver) classifyCaller(snap *PolicySnapshot, caller ProcessInfo) (isSelf, isProxy, isVPN bool, progRule ProgramRule, hasProg bool) {
	if snap == nil {
		return
	}
	if caller.PID != 0 && snap.SelfPID != 0 && caller.PID == snap.SelfPID {
		isSelf = true
		return
	}
	procName := fastLowerTrim(caller.Name)
	if (caller.PID != 0 && snap.UpstreamProxyPIDs[caller.PID]) ||
		(procName != "" && snap.ExemptProxyProcesses[procName]) ||
		(caller.PID != 0 && snap.UpstreamProxyPort > 0 && r.isDynamicProxy != nil && r.isDynamicProxy(snap.UpstreamProxyPort, caller.PID)) {
		isProxy = true
		return
	}
	if procName != "" && snap.VPNProcesses[procName] {
		isVPN = true
		return
	}
	if procName != "" || caller.Path != "" {
		progRule, hasProg = matchProgramRuleIndexed(snap, procName, strings.TrimSpace(caller.Path))
	}
	return
}

// HandleQuery resolves a raw DNS wire query using Net Router's active policy
// snapshot, returning real IPv4 answers and populating IPDomainCache.
func (r *DNSResolver) HandleQuery(ctx context.Context, wire []byte, caller ProcessInfo) []byte {
	r.totalQueries.Add(1)

	// Ultra-fast wire parser avoids dnsmessage.Message unpack/pack on hot cache
	// hits, AAAA/HTTPS suppression, and healthcheck probes.
	if qID, fastDomain, fastType, hasUpper, fastEDNS, fastOK := parseDNSQuestionFast(wire); fastOK {
		if fastDomain == dnsHealthcheckProbeDomainKey {
			return buildDNSErrorReply(wire, dnsmessage.RCodeNameError)
		}
		if fastType == dnsmessage.TypeAAAA || fastType == dnsTypeHTTPS {
			if reply := buildFastEmptySuccessWire(wire); len(reply) > 0 {
				return reply
			}
		}
		snap := r.getPolicy()
		if snap == nil {
			return buildDNSErrorReply(wire, dnsmessage.RCodeServerFailure)
		}
		callerIsSelf, callerIsProxy, callerIsVPN, _, callerHasProg := r.classifyCaller(snap, caller)
		if !callerIsSelf && !callerIsProxy && !callerIsVPN && !callerHasProg && !hasUpper {
			if cached, ok := r.lookupCacheCopy(dnsCacheKey{name: fastDomain, qtype: fastType}, qID, fastEDNS); ok {
				return cached
			}
		}
	}

	var req dnsmessage.Message
	if err := req.Unpack(wire); err != nil || len(req.Questions) == 0 {
		return buildDNSErrorReply(wire, dnsmessage.RCodeFormatError)
	}
	q := req.Questions[0]
	domain := normalizeDomain(q.Name.String())

	// Instant zero-network response for Engine.Start()'s loopback reachability self-probe.
	if domain == dnsHealthcheckProbeDomainKey {
		return buildDNSErrorReply(wire, dnsmessage.RCodeNameError)
	}

	// Suppress IPv6 AAAA and HTTPS (SVCB/ipv6hint) records so IPv4-routed
	// traffic stays deterministic and browsers cannot bypass via IPv6 hints.
	if q.Type == dnsmessage.TypeAAAA || q.Type == dnsTypeHTTPS {
		return buildEmptySuccessReply(req)
	}

	snap := r.getPolicy()
	if snap == nil {
		return buildDNSErrorReply(wire, dnsmessage.RCodeServerFailure)
	}
	epoch := r.policyEpoch.Load()

	callerIsSelf, callerIsProxy, callerIsVPN, callerProg, callerHasProg := r.classifyCaller(snap, caller)
	isBypassDomain := snap.DirectDNSBypassDomains[domain]

	cacheKey := dnsCacheKey{name: domain, qtype: q.Type}
	clientHasEDNS := hasEDNS0(req)
	cacheEligible := !callerIsSelf && !callerIsProxy && !callerIsVPN && !callerHasProg

	if cacheEligible {
		if cached, ok := r.lookupCacheCopy(cacheKey, req.Header.ID, clientHasEDNS); ok {
			return adaptDNSReplyCase(cached, req)
		}
	}

	// Singleflight deduplication for concurrent normal queries on the same (domain, qtype).
	var sfCall *dnsInflightCall
	if cacheEligible {
		r.inflightMu.Lock()
		if existing, ok := r.inflight[cacheKey]; ok {
			r.inflightMu.Unlock()
			select {
			case <-existing.done:
				if len(existing.resp) > 0 && (clientHasEDNS || len(existing.resp) <= 512) {
					return adaptDNSReplyForClient(existing.resp, req)
				}
			case <-ctx.Done():
				return buildDNSErrorReply(wire, dnsmessage.RCodeServerFailure)
			}
		} else {
			sfCall = &dnsInflightCall{done: make(chan struct{})}
			r.inflight[cacheKey] = sfCall
			r.inflightMu.Unlock()
		}
	}

	var sfResp []byte
	if sfCall != nil {
		defer func() {
			sfCall.resp = sfResp
			r.inflightMu.Lock()
			if r.inflight[cacheKey] == sfCall {
				delete(r.inflight, cacheKey)
			}
			r.inflightMu.Unlock()
			close(sfCall.done)
		}()
	}

	// Detach leader resolution from a single caller's cancellation when sharing
	// via singleflight, while still honoring resolver Close() via r.rootContext().
	resolveCtx := ctx
	var resolveCancel context.CancelFunc
	if sfCall != nil {
		resolveCtx, resolveCancel = context.WithTimeout(r.rootContext(), defaultDNSTimeout)
		defer resolveCancel()
	}

	routeRule, rrLen := matchBestDomainRouteRuleSnap(snap, domain)
	domainRule, drLen := matchBestDomainPolicyRuleSnap(snap, domain)

	queryProxyDNS := func() ([]byte, error) {
		var pResp []byte
		var pErr error
		if snap.UpstreamProxyAddr != "" && !r.isProxyDialBackedOff(snap.UpstreamProxyAddr) {
			proxyServers := chooseProxyDNSServers(snap.ProxyDNSServers)
			socksCtx, socksCancel := context.WithTimeout(resolveCtx, 3*time.Second)
			pResp, pErr = r.queryViaSOCKS5TCP(socksCtx, snap.UpstreamProxyAddr, snap.ProxyUplinkNIC, proxyServers, wire)
			socksCancel()
			if errors.Is(pErr, errProxyDialFailed) {
				r.markProxyDialBackedOff(snap.UpstreamProxyAddr, 5*time.Second)
			}
		}
		if (pErr != nil || len(pResp) == 0) && snap.ProxyTUNAdapter.Valid() {
			// Portless proxy fallback: query real-IP DoH directly bound to the
			// external proxy client's TUN interface.
			tunCtx, tunCancel := context.WithTimeout(resolveCtx, 3*time.Second)
			pResp, pErr = r.queryDirectServers(tunCtx, snap.ProxyTUNAdapter, chooseProxyTUNDoHServers(snap.ProxyDNSServers), wire)
			tunCancel()
		}
		if pErr != nil || len(pResp) == 0 {
			servers := chooseDNSServers(snap.DirectDNSServers, snap.DirectNIC.DNSServers)
			pResp, pErr = r.queryDirectServers(resolveCtx, snap.DirectNIC, servers, wire)
		}
		return pResp, pErr
	}

	dnsRespSuccess := func(b []byte) bool {
		if len(b) < 12 {
			return false
		}
		return dnsmessage.RCode(b[3]&0x0F) == dnsmessage.RCodeSuccess
	}

	queryTargetAdapterDNS := func(target AdapterBinding, preferred []string) ([]byte, error) {
		if target.IsProxyTUN {
			tunCtx, tunCancel := context.WithTimeout(resolveCtx, 2500*time.Millisecond)
			tResp, tErr := r.queryDirectServers(tunCtx, target, chooseProxyTUNDoHServers(snap.ProxyDNSServers), wire)
			tunCancel()
			if tErr == nil && dnsRespSuccess(tResp) {
				return tResp, nil
			}
		}
		if target.ID != snap.DirectNIC.ID {
			var targetPreferred []string
			if len(preferred) > 0 && serverInList(preferred[0], target.DNSServers) {
				targetPreferred = preferred
			}
			rawTargetServers := chooseDNSServers(targetPreferred, target.DNSServers)
			// Skip servers recently marked dead on this target adapter so a blocked/dead
			// VPN DNS never stalls every query before falling back to DirectNIC DoH.
			liveTargetServers := make([]string, 0, len(rawTargetServers))
			now := time.Now()
			r.deadMu.RLock()
			for _, s := range rawTargetServers {
				if exp, dead := r.deadServers[target.ID+"|"+s]; !dead || !now.Before(exp) {
					liveTargetServers = append(liveTargetServers, s)
				}
			}
			r.deadMu.RUnlock()
			if len(liveTargetServers) > 0 {
				tCtx, tCancel := context.WithTimeout(resolveCtx, 1200*time.Millisecond)
				tResp, tErr := r.queryDirectServers(tCtx, target, liveTargetServers, wire)
				tCancel()
				if tErr == nil && dnsRespSuccess(tResp) {
					return tResp, nil
				}
			}
		}
		servers := chooseDNSServers(preferred, snap.DirectDNSServers, snap.DirectNIC.DNSServers)
		return r.queryDirectServers(resolveCtx, snap.DirectNIC, servers, wire)
	}

	var (
		resp []byte
		err  error
	)

	switch {
	case callerIsSelf:
		// Net Router itself may be bootstrapping a hostname-based DoH/DoT server
		// (e.g. https://dns.alidns.com/dns-query): restrict self-queries to
		// IP-literal upstreams so DNS never recurses into itself.
		servers := filterIPLiteralDNSServers(chooseDNSServers(snap.DirectDNSServers, snap.DirectNIC.DNSServers))
		if len(servers) == 0 {
			servers = []string{"https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query", "tls://223.5.5.5:853"}
		}
		resp, err = r.queryDirectServers(resolveCtx, snap.DirectNIC, servers, wire)

	case callerIsProxy || isBypassDomain:
		uplink := snap.ProxyUplinkNIC
		if !uplink.Valid() {
			uplink = snap.DirectNIC
		}
		servers := chooseDNSServers(snap.DirectDNSServers, uplink.DNSServers)
		resp, err = r.queryDirectServers(resolveCtx, uplink, servers, wire)

	case callerIsVPN:
		servers := chooseDNSServers(snap.DirectDNSServers, snap.DirectNIC.DNSServers)
		resp, err = r.queryDirectServers(resolveCtx, snap.DirectNIC, servers, wire)

	case callerHasProg:
		if callerProg.TargetAdapter.Valid() {
			resp, err = queryTargetAdapterDNS(callerProg.TargetAdapter, nil)
		} else if callerProg.Mode == "proxy" && !snap.DirectByDefault && hasProxyUpstream(snap) {
			resp, err = queryProxyDNS()
		} else {
			servers := chooseDNSServers(snap.DirectDNSServers, snap.DirectNIC.DNSServers)
			resp, err = r.queryDirectServers(resolveCtx, snap.DirectNIC, servers, wire)
		}

	// Keep exact parity with DecideAfterEarlyProcess: an explicit proxy DomainRule
	// beats a RouteRule only when strictly more specific (drLen > rrLen).
	case domainRule != nil && domainRule.Mode == "proxy" && (routeRule == nil || drLen > rrLen):
		if !snap.DirectByDefault && hasProxyUpstream(snap) {
			resp, err = queryProxyDNS()
		} else {
			servers := chooseDNSServers(snap.DirectDNSServers, snap.DirectNIC.DNSServers)
			resp, err = r.queryDirectServers(resolveCtx, snap.DirectNIC, servers, wire)
		}

	case routeRule != nil:
		var preferred []string
		if strings.TrimSpace(routeRule.DNS) != "" {
			if norm := normalizeDNSUpstream(routeRule.DNS); norm != "" {
				preferred = append(preferred, norm)
			}
		}
		if routeRule.TargetAdapter.Valid() {
			resp, err = queryTargetAdapterDNS(routeRule.TargetAdapter, preferred)
		} else {
			servers := chooseDNSServers(preferred, snap.DirectDNSServers, snap.DirectNIC.DNSServers)
			resp, err = r.queryDirectServers(resolveCtx, snap.DirectNIC, servers, wire)
		}

	case domainRule != nil && domainRule.Mode == "direct",
		strings.HasSuffix(domain, ".lan"),
		strings.HasSuffix(domain, ".local"),
		snap.DirectByDefault,
		!hasProxyUpstream(snap):
		servers := chooseDNSServers(snap.DirectDNSServers, snap.DirectNIC.DNSServers)
		resp, err = r.queryDirectServers(resolveCtx, snap.DirectNIC, servers, wire)

	default:
		resp, err = queryProxyDNS()
	}

	if err != nil || len(resp) == 0 {
		fail := buildDNSErrorReply(wire, dnsmessage.RCodeServerFailure)
		sfResp = fail
		return adaptDNSReplyForClient(fail, req)
	}

	// Extract A records, reject fake-IPs, publish /32 routes if needed, and cache IP->Domain.
	ips, minTTL, rcode, hasFake := extractIPv4Answers(resp, snap.FakeIPRanges)
	if hasFake {
		servers := chooseDNSServers(snap.DirectDNSServers, snap.DirectNIC.DNSServers)
		if directResp, dErr := r.queryDirectServers(resolveCtx, snap.DirectNIC, servers, wire); dErr == nil && len(directResp) > 0 {
			dIPs, dTTL, dRCode, dFake := extractIPv4Answers(directResp, snap.FakeIPRanges)
			if !dFake {
				resp, ips, minTTL, rcode, hasFake = directResp, dIPs, dTTL, dRCode, false
			}
		}
		// Never leak a Fake-IP into Windows Dnscache if even direct fallback failed.
		if hasFake {
			fail := buildDNSErrorReply(wire, dnsmessage.RCodeServerFailure)
			sfResp = fail
			return adaptDNSReplyForClient(fail, req)
		}
	}

	sameEpoch := r.policyEpoch.Load() == epoch
	if sameEpoch && len(ips) > 0 {
		if routeRule != nil && snap.ManagedDNSPrepare != nil {
			_ = snap.ManagedDNSPrepare(resolveCtx, domain, ips, minTTL)
		}
		if r.ipCache != nil {
			for _, ip := range ips {
				r.ipCache.Put(ip, domain, minTTL)
			}
		}
	}

	if sameEpoch && cacheEligible {
		switch rcode {
		case dnsmessage.RCodeSuccess:
			r.storeCache(cacheKey, resp, minTTL)
		case dnsmessage.RCodeNameError:
			r.storeCache(cacheKey, resp, 5*time.Second)
		}
	}

	sfResp = resp
	return adaptDNSReplyForClient(resp, req)
}

func isRetryableDNSRCode(wire []byte) (rcode dnsmessage.RCode, truncated bool, ok bool) {
	if len(wire) < 12 {
		return dnsmessage.RCodeFormatError, false, false
	}
	flags := binary.BigEndian.Uint16(wire[2:4])
	truncated = (flags & 0x0200) != 0
	rcode = dnsmessage.RCode(flags & 0x000F)
	switch rcode {
	case dnsmessage.RCodeServerFailure, dnsmessage.RCodeRefused, dnsmessage.RCodeFormatError:
		return rcode, truncated, true
	default:
		return rcode, truncated, false
	}
}

func (r *DNSResolver) markServerDead(adapterID, server string) {
	key := adapterID + "|" + server
	r.deadMu.Lock()
	r.deadServers[key] = time.Now().Add(deadServerBackoff)
	delete(r.slowStrikes, key)
	r.deadMu.Unlock()
}

func (r *DNSResolver) markServerSlowStrike(adapterID, server string) {
	key := adapterID + "|" + server
	r.deadMu.Lock()
	r.slowStrikes[key]++
	if r.slowStrikes[key] >= 2 {
		r.deadServers[key] = time.Now().Add(deadServerBackoff)
		delete(r.slowStrikes, key)
	}
	r.deadMu.Unlock()
}

func (r *DNSResolver) markServerAlive(adapterID, server string) {
	key := adapterID + "|" + server
	r.deadMu.RLock()
	_, exists := r.deadServers[key]
	_, hasStrike := r.slowStrikes[key]
	r.deadMu.RUnlock()
	if exists || hasStrike {
		r.deadMu.Lock()
		delete(r.deadServers, key)
		delete(r.slowStrikes, key)
		r.deadMu.Unlock()
	}
}

func (r *DNSResolver) orderServersByHealth(adapterID string, servers []string) []string {
	if len(servers) <= 1 {
		return servers
	}
	now := time.Now()
	r.deadMu.RLock()
	hasDead := len(r.deadServers) > 0
	if !hasDead {
		r.deadMu.RUnlock()
		return servers
	}
	healthy := make([]string, 0, len(servers))
	demoted := make([]string, 0, len(servers))
	for _, s := range servers {
		if exp, ok := r.deadServers[adapterID+"|"+s]; ok && now.Before(exp) {
			demoted = append(demoted, s)
		} else {
			healthy = append(healthy, s)
		}
	}
	r.deadMu.RUnlock()
	if len(demoted) == 0 {
		return servers
	}
	return append(healthy, demoted...)
}

// queryDirectServers queries direct DNS servers bound to adapter using
// health-ordered Happy-Eyeballs hedging: server #1 starts immediately, and if
// it has not answered within 150ms (e.g. a dead DHCP router DNS or a port-53
// blocked by an external proxy's WFP filter), server #2 races in parallel.
func (r *DNSResolver) queryDirectServers(ctx context.Context, adapter AdapterBinding, servers []string, wire []byte) ([]byte, error) {
	ordered := r.orderServersByHealth(adapter.ID, servers)
	if len(ordered) == 0 {
		return nil, errors.New("no direct DNS servers configured")
	}
	if len(ordered) == 1 {
		resp, err := r.queryOneDirectServer(ctx, adapter, ordered[0], wire)
		if err != nil {
			r.markServerDead(adapter.ID, ordered[0])
			return nil, err
		}
		r.markServerAlive(adapter.ID, ordered[0])
		return resp, nil
	}

	// Clone wire before launching hedged goroutines: callers (e.g. TUN UDP
	// forwarder) may reuse their receive buffer once the winning attempt returns
	// while a losing goroutine is still reading wire.
	wireCopy := append([]byte(nil), wire...)

	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type attemptRes struct {
		server string
		resp   []byte
		err    error
		rcode  dnsmessage.RCode
	}
	ch := make(chan attemptRes, len(ordered))
	launch := func(srv string) {
		go func() {
			aCtx, aCancel := context.WithTimeout(raceCtx, perServerDNSTimeout)
			resp, err := r.queryOneDirectServer(aCtx, adapter, srv, wireCopy)
			aCancel()
			var rcode dnsmessage.RCode
			if err == nil && len(resp) > 0 {
				var retryable bool
				rcode, _, retryable = isRetryableDNSRCode(resp)
				if retryable {
					err = errors.New("upstream returned retryable DNS error")
				}
			}
			ch <- attemptRes{server: srv, resp: resp, err: err, rcode: rcode}
		}()
	}

	// Start server 0 immediately; hedge server 1 after 150ms if needed; remaining servers sequentially if both fail.
	launch(ordered[0])
	launched := 1
	pending := 1
	hedgeTimer := time.NewTimer(hedgeDNSDelay)
	defer hedgeTimer.Stop()

	var (
		lastErr     error
		nxResp      []byte
		fallbackRes []byte
	)

	for pending > 0 {
		select {
		case <-hedgeTimer.C:
			if launched < len(ordered) {
				launch(ordered[launched])
				launched++
				pending++
				if launched < len(ordered) {
					hedgeTimer.Reset(hedgeDNSDelay)
				}
			}
		case res := <-ch:
			pending--
			if res.err == nil && len(res.resp) > 0 {
				r.markServerAlive(adapter.ID, res.server)
				if res.rcode == dnsmessage.RCodeSuccess {
					if res.server != ordered[0] {
						// Require two consecutive slow losses before demoting primary for 60s.
						r.markServerSlowStrike(adapter.ID, ordered[0])
					}
					return res.resp, nil
				}
				if res.rcode == dnsmessage.RCodeNameError {
					if len(nxResp) == 0 {
						nxResp = res.resp
					}
					// Public / encrypted resolvers returning NXDOMAIN are authoritative enough;
					// return immediately instead of fanning out across 4+ backup resolvers.
					if !isPrivateDNSServer(res.server) {
						return res.resp, nil
					}
				} else if len(fallbackRes) == 0 {
					fallbackRes = res.resp
				}
			} else {
				if res.err != nil {
					lastErr = res.err
					if !errors.Is(res.err, context.Canceled) {
						r.markServerDead(adapter.ID, res.server)
					}
				}
				if len(res.resp) > 0 && len(fallbackRes) == 0 {
					fallbackRes = res.resp
				}
			}
			if pending == 0 && launched < len(ordered) && raceCtx.Err() == nil {
				launch(ordered[launched])
				launched++
				pending++
			}
		case <-ctx.Done():
			if len(nxResp) > 0 {
				return nxResp, nil
			}
			return nil, ctx.Err()
		}
	}
	if len(nxResp) > 0 {
		return nxResp, nil
	}
	if len(fallbackRes) > 0 {
		return fallbackRes, nil
	}
	if lastErr == nil {
		lastErr = errors.New("all direct DNS servers failed")
	}
	return nil, lastErr
}

func (r *DNSResolver) queryOneDirectServer(ctx context.Context, adapter AdapterBinding, srv string, wire []byte) ([]byte, error) {
	lower := strings.ToLower(strings.TrimSpace(srv))
	switch {
	case strings.HasPrefix(lower, "https://"):
		return r.exchangeBoundDoH(ctx, adapter, srv, wire)
	case strings.HasPrefix(lower, "tls://"):
		return exchangeBoundDoT(ctx, adapter, srv, wire)
	default:
		resp, err := exchangeBoundUDP(ctx, adapter, srv, wire)
		if err == nil && len(resp) > 0 {
			if _, truncated, _ := isRetryableDNSRCode(resp); truncated {
				if tcpResp, tcpErr := exchangeBoundTCP(ctx, adapter, srv, wire); tcpErr == nil && len(tcpResp) > 0 {
					return tcpResp, nil
				}
			}
			return resp, nil
		}
		return nil, err
	}
}

func (r *DNSResolver) dohClientForAdapter(adapter AdapterBinding, endpoint string) *http.Client {
	key := dohClientKey{id: adapter.ID, index: adapter.Index, ip: adapter.LocalIP, endpoint: endpoint}
	r.dohMu.RLock()
	if c := r.dohClients[key]; c != nil {
		r.dohMu.RUnlock()
		return c
	}
	r.dohMu.RUnlock()

	r.dohMu.Lock()
	defer r.dohMu.Unlock()
	if c := r.dohClients[key]; c != nil {
		return c
	}
	adCopy := adapter
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return DialBoundTCP(ctx, adCopy, addr)
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   2 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	c := &http.Client{Transport: tr}
	r.dohClients[key] = c
	return c
}

func (r *DNSResolver) evictDoHClient(adapter AdapterBinding, endpoint string) {
	key := dohClientKey{id: adapter.ID, index: adapter.Index, ip: adapter.LocalIP, endpoint: endpoint}
	r.dohMu.Lock()
	if c := r.dohClients[key]; c != nil {
		c.CloseIdleConnections()
		delete(r.dohClients, key)
	}
	r.dohMu.Unlock()
}

func (r *DNSResolver) exchangeBoundDoH(ctx context.Context, adapter AdapterBinding, endpoint string, wire []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	client := r.dohClientForAdapter(adapter, endpoint)
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() == nil {
			r.evictDoHClient(adapter, endpoint)
		}
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("DoH %s status %d", endpoint, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65535))
	if err != nil {
		return nil, err
	}
	if len(body) < 12 {
		return nil, errors.New("short DoH response")
	}
	return body, nil
}

func exchangeBoundDoT(ctx context.Context, adapter AdapterBinding, endpoint string, wire []byte) ([]byte, error) {
	raw := strings.TrimPrefix(strings.TrimSpace(endpoint), "tls://")
	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		host, port = raw, "853"
	}
	target := net.JoinHostPort(host, port)
	conn, err := DialBoundTCP(ctx, adapter, target)
	if err != nil {
		return nil, err
	}
	tlsConn := tls.Client(conn, &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
	})
	if deadline, ok := ctx.Deadline(); ok {
		_ = tlsConn.SetDeadline(deadline)
	} else {
		_ = tlsConn.SetDeadline(time.Now().Add(perServerDNSTimeout))
	}
	stopCancel := context.AfterFunc(ctx, func() { _ = tlsConn.SetDeadline(time.Now()) })
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		stopCancel()
		_ = tlsConn.Close()
		return nil, err
	}
	stopCancel()
	defer tlsConn.Close()
	return exchangeTCPDNSConn(ctx, tlsConn, wire)
}

func (r *DNSResolver) isProxyDialBackedOff(proxyAddr string) bool {
	key := "proxy:" + strings.TrimSpace(proxyAddr)
	r.deadMu.RLock()
	until, ok := r.deadServers[key]
	r.deadMu.RUnlock()
	return ok && time.Now().Before(until)
}

func (r *DNSResolver) markProxyDialBackedOff(proxyAddr string, dur time.Duration) {
	key := "proxy:" + strings.TrimSpace(proxyAddr)
	r.deadMu.Lock()
	r.deadServers[key] = time.Now().Add(dur)
	r.deadMu.Unlock()
}

func (r *DNSResolver) queryViaSOCKS5TCP(ctx context.Context, proxyAddr string, uplink AdapterBinding, servers []string, wire []byte) ([]byte, error) {
	if strings.TrimSpace(proxyAddr) == "" {
		return nil, errors.New("no upstream proxy")
	}
	var lastErr error
	var fallbackResp []byte
	for _, srv := range servers {
		if ctx.Err() != nil {
			break
		}
		host, portStr, err := net.SplitHostPort(srv)
		if err != nil {
			host, portStr = srv, "53"
		}
		port := uint16(53)
		if p, pErr := net.LookupPort("tcp", portStr); pErr == nil && p > 0 && p <= 65535 {
			port = uint16(p)
		}
		attemptCtx, cancel := context.WithTimeout(ctx, perServerDNSTimeout)
		conn, err := DialUpstreamProxyTCPBound(attemptCtx, proxyAddr, uplink, host, port)
		if err != nil {
			cancel()
			lastErr = err
			// If the upstream proxy itself is unreachable (not a remote connect failure),
			// don't waste retries dialing the same dead proxy for remaining DNS servers.
			if !errors.Is(err, errProxyRemoteConnect) {
				break
			}
			continue
		}
		resp, err := exchangeTCPDNSConn(attemptCtx, conn, wire)
		_ = conn.Close()
		cancel()
		if err == nil && len(resp) > 0 {
			if _, _, retryable := isRetryableDNSRCode(resp); !retryable {
				return resp, nil
			}
			fallbackResp = resp
			lastErr = errors.New("upstream SOCKS5 DNS returned retryable error")
			continue
		}
		lastErr = err
	}
	if len(fallbackResp) > 0 {
		return fallbackResp, nil
	}
	return nil, lastErr
}

func exchangeBoundUDP(ctx context.Context, adapter AdapterBinding, server string, wire []byte) ([]byte, error) {
	conn, err := DialBoundUDP(ctx, adapter, ensureDNSPort(server))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(perServerDNSTimeout))
	}
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stopCancel()
	if _, err = conn.Write(wire); err != nil {
		return nil, err
	}
	bufPtr := dnsUDPBufPool.Get().(*[]byte)
	buf := *bufPtr
	defer dnsUDPBufPool.Put(bufPtr)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), buf[:n]...), nil
}

var dnsUDPBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 4096)
		return &b
	},
}

func isPrivateDNSServer(srv string) bool {
	lower := strings.ToLower(strings.TrimSpace(srv))
	if strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "tls://") {
		return false
	}
	host, _, err := net.SplitHostPort(lower)
	if err != nil {
		host = lower
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return false
	}
	return ip.Unmap().IsPrivate() || ip.Unmap().IsLoopback() || ip.Unmap().IsLinkLocalUnicast()
}

func dnsServerHostIsIPLiteral(srv string) bool {
	s := strings.TrimSpace(srv)
	lower := strings.ToLower(s)
	var host string
	switch {
	case strings.HasPrefix(lower, "https://"), strings.HasPrefix(lower, "http://"):
		if u, err := url.Parse(s); err == nil {
			host = u.Hostname()
		}
	case strings.HasPrefix(lower, "tls://"):
		h, _, err := net.SplitHostPort(strings.TrimPrefix(s, "tls://"))
		if err != nil {
			h = strings.TrimPrefix(s, "tls://")
		}
		host = h
	default:
		h, _, err := net.SplitHostPort(s)
		if err != nil {
			h = s
		}
		host = h
	}
	_, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err == nil
}

func filterIPLiteralDNSServers(servers []string) []string {
	out := make([]string, 0, len(servers))
	for _, s := range servers {
		if dnsServerHostIsIPLiteral(s) {
			out = append(out, s)
		}
	}
	return out
}

func exchangeBoundTCP(ctx context.Context, adapter AdapterBinding, server string, wire []byte) ([]byte, error) {
	conn, err := DialBoundTCP(ctx, adapter, ensureDNSPort(server))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return exchangeTCPDNSConn(ctx, conn, wire)
}

func exchangeTCPDNSConn(ctx context.Context, conn net.Conn, wire []byte) ([]byte, error) {
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	}
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stopCancel()

	frame := make([]byte, 2+len(wire))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(wire)))
	copy(frame[2:], wire)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen <= 0 || respLen > 65535 {
		return nil, errors.New("invalid TCP DNS response length")
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// findDNSTTLOffsets scans a raw DNS reply wire once when caching to locate the
// 4-byte TTL field of every Answer/Authority RR so cache hits can decrement
// TTLs in place in ~1ns with zero parsing.
func findDNSTTLOffsets(wire []byte) []int {
	if len(wire) < 12 {
		return nil
	}
	qdCount := int(binary.BigEndian.Uint16(wire[4:6]))
	anCount := int(binary.BigEndian.Uint16(wire[6:8]))
	nsCount := int(binary.BigEndian.Uint16(wire[8:10]))
	skipName := func(pos int) (int, bool) {
		for jumps := 0; pos < len(wire) && jumps < 128; jumps++ {
			l := int(wire[pos])
			if l == 0 {
				return pos + 1, true
			}
			if (l & 0xC0) == 0xC0 {
				if pos+2 > len(wire) {
					return 0, false
				}
				return pos + 2, true
			}
			if (l & 0xC0) != 0 {
				return 0, false
			}
			pos += 1 + l
		}
		return 0, false
	}
	pos := 12
	for i := 0; i < qdCount; i++ {
		var ok bool
		pos, ok = skipName(pos)
		if !ok || pos+4 > len(wire) {
			return nil
		}
		pos += 4
	}
	totalRR := anCount + nsCount
	if totalRR <= 0 {
		return nil
	}
	offsets := make([]int, 0, totalRR)
	for i := 0; i < totalRR; i++ {
		var ok bool
		pos, ok = skipName(pos)
		if !ok || pos+10 > len(wire) {
			break
		}
		offsets = append(offsets, pos+4) // TYPE(2) + CLASS(2) -> TTL(4)
		rdLen := int(binary.BigEndian.Uint16(wire[pos+8 : pos+10]))
		pos += 10 + rdLen
		if pos > len(wire) {
			break
		}
	}
	return offsets
}

func (r *DNSResolver) lookupCacheCopy(key dnsCacheKey, qID uint16, clientHasEDNS bool) ([]byte, bool) {
	r.cacheMu.RLock()
	entry, ok := r.cache[key]
	r.cacheMu.RUnlock()
	if !ok {
		return nil, false
	}
	now := time.Now()
	if now.After(entry.expires) {
		return nil, false
	}
	if !clientHasEDNS && len(entry.wire) > 512 {
		return nil, false
	}
	out := make([]byte, len(entry.wire))
	copy(out, entry.wire)
	binary.BigEndian.PutUint16(out[:2], qID)
	if elapsed := uint32(now.Sub(entry.cachedAt) / time.Second); elapsed > 0 && len(entry.ttlOffsets) > 0 {
		for _, off := range entry.ttlOffsets {
			if off+4 <= len(out) {
				orig := binary.BigEndian.Uint32(out[off : off+4])
				var rem uint32 = 1
				if orig > elapsed {
					rem = orig - elapsed
				}
				binary.BigEndian.PutUint32(out[off:off+4], rem)
			}
		}
	}
	return out, true
}

func (r *DNSResolver) storeCache(key dnsCacheKey, wire []byte, ttl time.Duration) {
	if ttl < 5*time.Second {
		ttl = 5 * time.Second
	}
	if ttl > 120*time.Second {
		ttl = 120 * time.Second
	}
	now := time.Now()
	copied := append([]byte(nil), wire...)
	lowercaseDNSQuestionQNAME(copied)
	offsets := findDNSTTLOffsets(copied)
	r.cacheMu.Lock()
	if len(r.cache) >= maxDNSCacheItems {
		for k, v := range r.cache {
			if now.After(v.expires) || len(r.cache) >= maxDNSCacheItems {
				delete(r.cache, k)
				if len(r.cache) < maxDNSCacheItems-256 {
					break
				}
			}
		}
	}
	r.cache[key] = dnsCacheEntry{
		wire:       copied,
		cachedAt:   now,
		expires:    now.Add(ttl),
		ttlOffsets: offsets,
	}
	r.cacheMu.Unlock()
}

func lowercaseDNSQuestionQNAME(wire []byte) {
	if len(wire) < 13 || binary.BigEndian.Uint16(wire[4:6]) == 0 {
		return
	}
	pos := 12
	for pos < len(wire) {
		l := int(wire[pos])
		pos++
		if l == 0 {
			return
		}
		if l&0xC0 != 0 || pos+l > len(wire) {
			return
		}
		for i := 0; i < l; i++ {
			b := wire[pos+i]
			if b >= 'A' && b <= 'Z' {
				wire[pos+i] = b + ('a' - 'A')
			}
		}
		pos += l
	}
}

func isGatewayFakeIP(addr netip.Addr, extra []netip.Prefix) bool {
	addr = addr.Unmap()
	if defaultBenchmarkFakeNet.Contains(addr) {
		return true
	}
	for _, p := range extra {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func extractIPv4Answers(wire []byte, extraFakeRanges []netip.Prefix) ([]netip.Addr, time.Duration, dnsmessage.RCode, bool) {
	var msg dnsmessage.Message
	if err := msg.Unpack(wire); err != nil {
		return nil, 10 * time.Second, dnsmessage.RCodeFormatError, false
	}
	var ips []netip.Addr
	var minTTL uint32
	hasFake := false
	for _, ans := range msg.Answers {
		if aRec, ok := ans.Body.(*dnsmessage.AResource); ok {
			addr := netip.AddrFrom4(aRec.A)
			if isGatewayFakeIP(addr, extraFakeRanges) {
				hasFake = true
				continue
			}
			ips = append(ips, addr)
			if minTTL == 0 || (ans.Header.TTL > 0 && ans.Header.TTL < minTTL) {
				minTTL = ans.Header.TTL
			}
		}
	}
	ttl := time.Duration(minTTL) * time.Second
	if ttl < 5*time.Second {
		ttl = 5 * time.Second
	}
	return ips, ttl, msg.Header.RCode, hasFake
}

func hasEDNS0(msg dnsmessage.Message) bool {
	for _, add := range msg.Additionals {
		if add.Header.Type == dnsmessage.TypeOPT {
			return true
		}
	}
	return false
}

func adaptDNSReplyCase(out []byte, req dnsmessage.Message) []byte {
	if len(out) <= 12 || len(req.Questions) == 0 {
		return out
	}
	wantName := req.Questions[0].Name
	var msg dnsmessage.Parser
	if _, err := msg.Start(out); err == nil {
		if q, err := msg.Question(); err == nil && q.Name.Length == wantName.Length &&
			strings.EqualFold(q.Name.String(), wantName.String()) && q.Name.String() != wantName.String() {
			var parsed dnsmessage.Message
			if parsed.Unpack(out) == nil && len(parsed.Questions) > 0 {
				parsed.Questions[0].Name = wantName
				if repacked, err := parsed.Pack(); err == nil {
					return repacked
				}
			}
		}
	}
	return out
}

func adaptDNSReplyForClient(wire []byte, req dnsmessage.Message) []byte {
	if len(wire) < 12 {
		return wire
	}
	out := append([]byte(nil), wire...)
	binary.BigEndian.PutUint16(out[:2], req.Header.ID)
	return adaptDNSReplyCase(out, req)
}

func chooseDNSServers(lists ...[]string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, list := range lists {
		for _, item := range list {
			s := normalizeDNSUpstream(item)
			if s == "" || seen[s] {
				continue
			}
			seen[s] = true
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return []string{"https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query", "tls://223.5.5.5:853", "223.5.5.5:53"}
	}
	return out
}

func chooseProxyTUNDoHServers(configured []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, item := range configured {
		s := normalizeDNSUpstream(item)
		if strings.HasPrefix(strings.ToLower(s), "https://") && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, def := range []string{"https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"} {
		if !seen[def] {
			out = append(out, def)
		}
	}
	return out
}

func chooseProxyDNSServers(configured []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, item := range configured {
		s := ensureDNSPort(item)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	for _, def := range []string{"1.1.1.1:53", "8.8.8.8:53"} {
		if !seen[def] {
			out = append(out, def)
		}
	}
	return out
}

// normalizeDNSUpstream accepts IPv4 DoH ("https://223.5.5.5/dns-query"),
// IPv4 DoT ("tls://223.5.5.5:853"), or plain IPv4 UDP/TCP ("223.5.5.5:53").
// Hostname-based DoH/DoT URLs are skipped to avoid bootstrap DNS recursion.
func normalizeDNSUpstream(raw string) string {
	s := strings.TrimSuffix(strings.TrimSpace(raw), "#DIRECT")
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "https://") {
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" {
			return ""
		}
		if ip, ipErr := netip.ParseAddr(u.Hostname()); ipErr == nil && ip.Unmap().Is4() {
			return s
		}
		return ""
	}
	if strings.HasPrefix(lower, "tls://") {
		rest := strings.TrimSpace(s[len("tls://"):])
		host, port, err := net.SplitHostPort(rest)
		if err != nil {
			host, port = rest, "853"
		}
		if ip, ipErr := netip.ParseAddr(strings.Trim(host, "[]")); ipErr == nil && ip.Unmap().Is4() {
			return "tls://" + net.JoinHostPort(ip.Unmap().String(), port)
		}
		return ""
	}
	if strings.HasPrefix(lower, "udp://") {
		s = s[len("udp://"):]
	} else if strings.HasPrefix(lower, "tcp://") {
		s = s[len("tcp://"):]
	}
	return ensureDNSPort(s)
}

func ensureDNSPort(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.HasPrefix(strings.ToLower(s), "https://") || strings.HasPrefix(strings.ToLower(s), "tls://") {
		return ""
	}
	if host, port, err := net.SplitHostPort(s); err == nil {
		if addr, aErr := netip.ParseAddr(strings.Trim(host, "[]")); aErr == nil && addr.Unmap().Is4() && port != "" {
			return net.JoinHostPort(addr.Unmap().String(), port)
		}
		return ""
	}
	if addr, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil && addr.Unmap().Is4() {
		return net.JoinHostPort(addr.Unmap().String(), "53")
	}
	return ""
}

func serverInList(target string, list []string) bool {
	want := normalizeDNSUpstream(target)
	if want == "" {
		return false
	}
	for _, item := range list {
		if normalizeDNSUpstream(item) == want {
			return true
		}
	}
	return false
}

func buildEmptySuccessReply(req dnsmessage.Message) []byte {
	resp := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 req.Header.ID,
			Response:           true,
			RecursionDesired:   req.Header.RecursionDesired,
			RecursionAvailable: true,
			RCode:              dnsmessage.RCodeSuccess,
		},
		Questions: req.Questions,
	}
	wire, _ := resp.Pack()
	return wire
}

func buildDNSErrorReply(reqWire []byte, rcode dnsmessage.RCode) []byte {
	var req dnsmessage.Message
	if err := req.Unpack(reqWire); err != nil {
		return nil
	}
	resp := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 req.Header.ID,
			Response:           true,
			RecursionDesired:   req.Header.RecursionDesired,
			RecursionAvailable: true,
			RCode:              rcode,
		},
		Questions: req.Questions,
	}
	wire, _ := resp.Pack()
	return wire
}
