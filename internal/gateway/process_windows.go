//go:build windows

package gateway

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	tcpTableOwnerPIDAll  = 5
	udpTableOwnerPID     = 1
	afInet               = 2
	afInet6              = 23
	mibTCPStateListen    = 2
	mibTCPStateSynSent   = 3
	mibTCPStateSynRcvd   = 4
	mibTCPStateEstab     = 5
	errInsufficientBuf   = 122
	socketTableCacheTTL  = 15 * time.Millisecond
	pidCacheFastTTL      = 400 * time.Millisecond
	pidCacheVerifyTTL    = 30 * time.Second
)

var (
	modIPHlpAPI        = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTCP = modIPHlpAPI.NewProc("GetExtendedTcpTable")
	procGetExtendedUDP = modIPHlpAPI.NewProc("GetExtendedUdpTable")

	ipTableBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, 64*1024)
			return &b
		},
	}
)

type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPID  uint32
}

type mibTCP6RowOwnerPID struct {
	LocalAddr     [16]byte
	LocalScopeID  uint32
	LocalPort     uint32
	RemoteAddr    [16]byte
	RemoteScopeID uint32
	RemotePort    uint32
	State         uint32
	OwningPID     uint32
}

func tcpRowStatePriority(state uint32) uint8 {
	switch state {
	case mibTCPStateEstab, mibTCPStateSynSent, mibTCPStateSynRcvd:
		return 2
	case mibTCPStateListen:
		return 0
	default:
		return 1
	}
}

type mibUDPRowOwnerPID struct {
	LocalAddr uint32
	LocalPort uint32
	OwningPID uint32
}

type ProcessInfo struct {
	PID  uint32
	Name string
	Path string
}

// LocalProxyListener describes a verified local SOCKS5/HTTP proxy listener
// discovered purely from Windows socket tables + protocol handshake (zero
// vendor APIs or hardcoded port numbers).
type LocalProxyListener struct {
	Port        uint16
	Addr        string
	Protocol    string // "socks5" or "http"
	ProcessName string
	PID         uint32
}

type nonProxyPortKey struct {
	port uint16
	pid  uint32
}

var (
	nonProxyPortCacheMu sync.Mutex
	nonProxyPortCache   = make(map[nonProxyPortKey]time.Time, 32)
)

const (
	nonProxyPortDefinitiveTTL = 60 * time.Second
	nonProxyPortTimeoutTTL    = 15 * time.Second
)

// DiscoverLocalProxyListeners inspects active local TCP listeners (optionally
// filtered by knownProxyExeNames when non-empty) and probes each non-system
// listening port purely by wire protocol (SOCKS5 / HTTP CONNECT handshake) so
// any local proxy software is discovered generically without vendor lists.
// Known non-proxy listeners keyed by (port, pid) are cached so databases and
// local dev servers are not repeatedly probed.
func DiscoverLocalProxyListeners(knownProxyExeNames map[string]bool) []LocalProxyListener {
	now := time.Now()
	snap := refreshTCPTableSnapshot(now.UnixNano())
	listenPorts := make(map[uint16]uint32, 32)
	if snap != nil {
		for port, pid := range snap.byListenPort {
			listenPorts[port] = pid
		}
	}
	// Also include dual-stack IPv6 ([::]:port) listeners that accept IPv4 loopback.
	for port, pid := range scanTCP6ListenPorts() {
		if _, exists := listenPorts[port]; !exists {
			listenPorts[port] = pid
		}
	}
	if len(listenPorts) == 0 {
		return nil
	}
	selfPID := uint32(os.Getpid())
	type rawCand struct {
		port uint16
		pid  uint32
	}
	var rawCands []rawCand
	nonProxyPortCacheMu.Lock()
	if len(nonProxyPortCache) > 256 {
		for k, exp := range nonProxyPortCache {
			if now.After(exp) {
				delete(nonProxyPortCache, k)
			}
		}
	}
	for port, pid := range listenPorts {
		if port < 1024 || port > 49151 || pid <= 4 || pid == selfPID {
			continue
		}
		if exp, ok := nonProxyPortCache[nonProxyPortKey{port: port, pid: pid}]; ok && now.Before(exp) {
			continue
		}
		rawCands = append(rawCands, rawCand{port: port, pid: pid})
	}
	nonProxyPortCacheMu.Unlock()
	if len(rawCands) == 0 {
		return nil
	}
	type cand struct {
		port uint16
		proc ProcessInfo
	}
	cands := make([]cand, 0, len(rawCands))
	for _, rc := range rawCands {
		proc := resolveProcessInfo(rc.pid)
		lower := strings.ToLower(strings.TrimSpace(proc.Name))
		if lower != "" && isWindowsSystemListenerExe(lower) {
			continue
		}
		if len(knownProxyExeNames) > 0 && (lower == "" || !knownProxyExeNames[lower]) {
			continue
		}
		cands = append(cands, cand{port: rc.port, proc: proc})
	}
	if len(cands) == 0 {
		return nil
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].port < cands[j].port })
	results := make([]LocalProxyListener, len(cands))
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for i, c := range cands {
		i, c := i, c
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(c.port)))
			proto, cacheTTL := probeLocalProxyProtocolWithTTL(addr)
			if proto == "" {
				if cacheTTL > 0 {
					nonProxyPortCacheMu.Lock()
					nonProxyPortCache[nonProxyPortKey{port: c.port, pid: c.proc.PID}] = time.Now().Add(cacheTTL)
					nonProxyPortCacheMu.Unlock()
				}
				return
			}
			results[i] = LocalProxyListener{
				Port:        c.port,
				Addr:        addr,
				Protocol:    proto,
				ProcessName: c.proc.Name,
				PID:         c.proc.PID,
			}
		}()
	}
	wg.Wait()
	out := make([]LocalProxyListener, 0, len(cands))
	for _, r := range results {
		if r.Port != 0 {
			out = append(out, r)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if (out[i].Protocol == "socks5") != (out[j].Protocol == "socks5") {
			return out[i].Protocol == "socks5"
		}
		return out[i].Port < out[j].Port
	})
	return out
}

func scanTCP6ListenPorts() map[uint16]uint32 {
	if procGetExtendedTCP.Find() != nil {
		return nil
	}
	bufPtr := ipTableBufPool.Get().(*[]byte)
	buf := *bufPtr
	defer func() {
		if cap(buf) <= 512*1024 {
			*bufPtr = buf
			ipTableBufPool.Put(bufPtr)
		}
	}()
	var ret uintptr
	for attempt := 0; attempt < 3; attempt++ {
		size := uint32(len(buf))
		ret, _, _ = procGetExtendedTCP.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, afInet6, tcpTableOwnerPIDAll, 0)
		if ret == 0 {
			break
		}
		if ret == errInsufficientBuf && size > 4 {
			buf = make([]byte, size+8192)
			continue
		}
		return nil
	}
	if ret != 0 || len(buf) < 4 {
		return nil
	}
	count := binary.NativeEndian.Uint32(buf[:4])
	rowSize := unsafe.Sizeof(mibTCP6RowOwnerPID{})
	if int(4+uintptr(count)*rowSize) > len(buf) {
		count = uint32((uintptr(len(buf)) - 4) / rowSize)
	}
	rows := unsafe.Slice((*mibTCP6RowOwnerPID)(unsafe.Pointer(&buf[4])), count)
	out := make(map[uint16]uint32, 16)
	for i := range rows {
		row := &rows[i]
		if row.OwningPID == 0 || row.State != mibTCPStateListen {
			continue
		}
		// Only dual-stack unspecified ([::]) listeners accept IPv4 loopback connections.
		if !isIPv6Unspecified(row.LocalAddr) {
			continue
		}
		lPort := htons16(uint16(row.LocalPort & 0xFFFF))
		if _, exists := out[lPort]; !exists {
			out[lPort] = row.OwningPID
		}
	}
	return out
}

func isIPv6Unspecified(addr [16]byte) bool {
	for _, b := range addr {
		if b != 0 {
			return false
		}
	}
	return true
}

func isIPv6LoopbackOrUnspecified(addr [16]byte) bool {
	if isIPv6Unspecified(addr) {
		return true
	}
	for i := 0; i < 15; i++ {
		if addr[i] != 0 {
			return false
		}
	}
	return addr[15] == 1
}

func isIPv4LoopbackRaw(raw uint32) bool {
	var b [4]byte
	binary.NativeEndian.PutUint32(b[:], raw)
	return b[0] == 127
}

func isWindowsSystemListenerExe(lowerName string) bool {
	switch lowerName {
	case "system", "svchost.exe", "lsass.exe", "services.exe", "wininit.exe", "spoolsv.exe", "winlogon.exe", "msdtc.exe":
		return true
	default:
		return false
	}
}

func readHTTPStatusCode(addr, request string, timeout time.Duration) string {
	conn, err := net.DialTimeout("tcp4", addr, timeout)
	if err != nil {
		return ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte(request)); err != nil {
		return ""
	}
	var httpResp [64]byte
	hn, herr := conn.Read(httpResp[:])
	if herr != nil || hn < 12 || !strings.HasPrefix(string(httpResp[:hn]), "HTTP/1.") {
		return ""
	}
	firstLine := string(httpResp[:hn])
	if idx := strings.IndexAny(firstLine, "\r\n"); idx >= 0 {
		firstLine = firstLine[:idx]
	}
	fields := strings.Fields(firstLine)
	if len(fields) < 2 {
		return ""
	}
	return fields[1]
}

func probeLocalProxyProtocol(addr string) string {
	proto, _ := probeLocalProxyProtocolWithTTL(addr)
	return proto
}

func probeLocalProxyProtocolWithTTL(addr string) (string, time.Duration) {
	const probeTimeout = 60 * time.Millisecond
	conn, err := net.DialTimeout("tcp4", addr, probeTimeout)
	if err != nil {
		return "", 0
	}
	_ = conn.SetDeadline(time.Now().Add(probeTimeout))
	// Strict RFC 1928 no-auth SOCKS5 greeting: VER=5, NMETHODS=1, NOAUTH=0.
	_, wErr := conn.Write([]byte{0x05, 0x01, 0x00})
	var resp [16]byte
	var n int
	var rErr error
	if wErr == nil {
		n, rErr = conn.Read(resp[:])
	}
	_ = conn.Close()
	if wErr == nil && rErr == nil && n == 2 && resp[0] == 0x05 && resp[1] == 0x00 {
		return "socks5", 0
	}
	socksTimedOut := false
	if ne, ok := rErr.(net.Error); ok && ne.Timeout() {
		socksTimedOut = true
	}
	// Test HTTP CONNECT forward proxy behavior:
	// - 200 / 407 are unambiguous HTTP proxy responses.
	// - 502 / 503 can come from a real HTTP proxy rejecting 127.0.0.1:0 OR from a
	//   local reverse proxy with a dead upstream; distinguish them by sending a
	//   plain origin-form GET / (reverse proxies return 502/503 to GET / too,
	//   whereas forward proxies reject origin-form requests with 400/404/405/501).
	code := readHTTPStatusCode(addr, "CONNECT 127.0.0.1:0 HTTP/1.1\r\nHost: 127.0.0.1:0\r\n\r\n", probeTimeout)
	switch code {
	case "200", "407":
		return "http", 0
	case "502", "503":
		getCode := readHTTPStatusCode(addr, "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", probeTimeout)
		if getCode == "400" || getCode == "404" || getCode == "405" || getCode == "501" {
			return "http", 0
		}
	}
	if socksTimedOut && code == "" {
		return "", nonProxyPortTimeoutTTL
	}
	return "", nonProxyPortDefinitiveTTL
}

type pidCacheEntry struct {
	info        ProcessInfo
	creationLow uint32
	creationHi  uint32
	fastUntilNS int64
	expiresNS   int64
}

type tcp4TupleKey struct {
	localIP    uint32
	remoteIP   uint32
	localPort  uint16
	remotePort uint16
}

type ipPortKey struct {
	ip   uint32
	port uint16
}

type tcpTableSnapshot struct {
	createdNS    int64
	by4Tuple     map[tcp4TupleKey]uint32
	byLocal      map[ipPortKey]uint32
	byWildcard   map[uint16]uint32
	byListenPort map[uint16]uint32
}

type udpTableSnapshot struct {
	createdNS  int64
	byLocal    map[ipPortKey]uint32
	byWildcard map[uint16]uint32
}

var (
	tcpSnapPtr  atomic.Pointer[tcpTableSnapshot]
	tcpSnapMu   sync.Mutex
	udpSnapPtr  atomic.Pointer[udpTableSnapshot]
	udpSnapMu   sync.Mutex
)

var pidCache = struct {
	mu      sync.RWMutex
	entries map[uint32]pidCacheEntry
}{
	entries: make(map[uint32]pidCacheEntry, 256),
}

// LookupTCPProcess finds the owning Windows process for a local IPv4 TCP socket.
func LookupTCPProcess(localIP netip.Addr, localPort uint16) (ProcessInfo, bool) {
	return LookupTCPProcess4Tuple(localIP, localPort, netip.Addr{}, 0)
}

// LookupTCPProcess4Tuple matches the full 4-tuple first (avoiding TIME_WAIT
// PID=0 and LISTEN row collisions), falling back to local IP + local port.
func LookupTCPProcess4Tuple(localIP netip.Addr, localPort uint16, remoteIP netip.Addr, remotePort uint16) (ProcessInfo, bool) {
	pid, ok := findTCP4OwnerPID(localIP.Unmap(), localPort, remoteIP.Unmap(), remotePort, false)
	if !ok || pid == 0 {
		return ProcessInfo{}, false
	}
	return resolveProcessInfo(pid), true
}

// LookupUDPProcess finds the owning Windows process for a local IPv4 UDP socket.
func LookupUDPProcess(localIP netip.Addr, localPort uint16) (ProcessInfo, bool) {
	pid, ok := findUDP4OwnerPID(localIP.Unmap(), localPort)
	if !ok || pid == 0 {
		return ProcessInfo{}, false
	}
	return resolveProcessInfo(pid), true
}

// FindTCPListenerProcess locates the process listening on a local TCP port
// (IPv4 first, then IPv6 dual-stack listeners) to automatically exempt the
// active upstream proxy core from loops.
func FindTCPListenerProcess(port uint16) (ProcessInfo, bool) {
	if port == 0 {
		return ProcessInfo{}, false
	}
	pid, ok := findTCP4OwnerPID(netip.Addr{}, port, netip.Addr{}, 0, true)
	if !ok || pid == 0 {
		pid, ok = findTCP6ListenerPID(port)
	}
	if !ok || pid == 0 {
		return ProcessInfo{}, false
	}
	return resolveProcessInfo(pid), true
}

func findTCP6ListenerPID(port uint16) (uint32, bool) {
	if procGetExtendedTCP.Find() != nil {
		return 0, false
	}
	bufPtr := ipTableBufPool.Get().(*[]byte)
	buf := *bufPtr
	defer func() {
		if cap(buf) <= 512*1024 {
			*bufPtr = buf
			ipTableBufPool.Put(bufPtr)
		}
	}()
	var ret uintptr
	for attempt := 0; attempt < 3; attempt++ {
		size := uint32(len(buf))
		ret, _, _ = procGetExtendedTCP.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, afInet6, tcpTableOwnerPIDAll, 0)
		if ret == 0 {
			break
		}
		if ret == errInsufficientBuf && size > 4 {
			buf = make([]byte, size+8192)
			continue
		}
		return 0, false
	}
	if ret != 0 || len(buf) < 4 {
		return 0, false
	}
	count := binary.NativeEndian.Uint32(buf[:4])
	rowSize := unsafe.Sizeof(mibTCP6RowOwnerPID{})
	if int(4+uintptr(count)*rowSize) > len(buf) {
		count = uint32((uintptr(len(buf)) - 4) / rowSize)
	}
	rows := unsafe.Slice((*mibTCP6RowOwnerPID)(unsafe.Pointer(&buf[4])), count)
	for i := range rows {
		row := &rows[i]
		if row.OwningPID == 0 || row.State != mibTCPStateListen {
			continue
		}
		if !isIPv6LoopbackOrUnspecified(row.LocalAddr) {
			continue
		}
		if htons16(uint16(row.LocalPort&0xFFFF)) == port {
			return row.OwningPID, true
		}
	}
	return 0, false
}

func htons16(v uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return binary.NativeEndian.Uint16(b[:])
}

func ip4ToUint32(ip netip.Addr) uint32 {
	a := ip.As4()
	return binary.NativeEndian.Uint32(a[:])
}

func lookupTCPInSnapshot(snap *tcpTableSnapshot, localIP netip.Addr, localPort uint16, remoteIP netip.Addr, remotePort uint16, listenOnly bool) (uint32, bool) {
	if snap == nil {
		return 0, false
	}
	if listenOnly {
		pid, ok := snap.byListenPort[localPort]
		return pid, ok && pid != 0
	}
	checkLocal := localIP.IsValid() && localIP.Is4()
	var lIP uint32
	if checkLocal {
		lIP = ip4ToUint32(localIP)
	}
	if remoteIP.IsValid() && remoteIP.Is4() && remotePort > 0 {
		rIP := ip4ToUint32(remoteIP)
		if checkLocal {
			if pid, ok := snap.by4Tuple[tcp4TupleKey{localIP: lIP, remoteIP: rIP, localPort: localPort, remotePort: remotePort}]; ok && pid != 0 {
				return pid, true
			}
		}
		if pid, ok := snap.by4Tuple[tcp4TupleKey{localIP: 0, remoteIP: rIP, localPort: localPort, remotePort: remotePort}]; ok && pid != 0 {
			return pid, true
		}
	}
	if checkLocal {
		if pid, ok := snap.byLocal[ipPortKey{ip: lIP, port: localPort}]; ok && pid != 0 {
			return pid, true
		}
	}
	if pid, ok := snap.byWildcard[localPort]; ok && pid != 0 {
		return pid, true
	}
	return 0, false
}

func findTCP4OwnerPID(localIP netip.Addr, localPort uint16, remoteIP netip.Addr, remotePort uint16, listenOnly bool) (uint32, bool) {
	nowNS := time.Now().UnixNano()
	if snap := tcpSnapPtr.Load(); snap != nil && nowNS-snap.createdNS < int64(socketTableCacheTTL) {
		if pid, ok := lookupTCPInSnapshot(snap, localIP, localPort, remoteIP, remotePort, listenOnly); ok {
			return pid, true
		}
		if listenOnly {
			// Fresh IPv4 listen snapshot missed: avoid rebuilding all 6 maps on every
			// IPv6 dual-stack listener lookup.
			return 0, false
		}
		// Fresh snapshot missed a brand-new outbound SYN: scan the pooled raw table
		// directly with zero map allocations instead of rebuilding 6 hash maps.
		return scanTCP4OwnerPIDDirect(localIP, localPort, remoteIP, remotePort)
	}
	snap := refreshTCPTableSnapshot(nowNS)
	return lookupTCPInSnapshot(snap, localIP, localPort, remoteIP, remotePort, listenOnly)
}

func scanTCP4OwnerPIDDirect(localIP netip.Addr, localPort uint16, remoteIP netip.Addr, remotePort uint16) (uint32, bool) {
	if procGetExtendedTCP.Find() != nil {
		return 0, false
	}
	bufPtr := ipTableBufPool.Get().(*[]byte)
	buf := *bufPtr
	defer func() {
		if cap(buf) <= 512*1024 {
			*bufPtr = buf
			ipTableBufPool.Put(bufPtr)
		}
	}()
	var ret uintptr
	for attempt := 0; attempt < 3; attempt++ {
		size := uint32(len(buf))
		ret, _, _ = procGetExtendedTCP.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, afInet, tcpTableOwnerPIDAll, 0)
		if ret == 0 {
			break
		}
		if ret == errInsufficientBuf && size > 4 {
			buf = make([]byte, size+8192)
			continue
		}
		return 0, false
	}
	if ret != 0 || len(buf) < 4 {
		return 0, false
	}
	count := binary.NativeEndian.Uint32(buf[:4])
	rowSize := unsafe.Sizeof(mibTCPRowOwnerPID{})
	if int(4+uintptr(count)*rowSize) > len(buf) {
		count = uint32((uintptr(len(buf)) - 4) / rowSize)
	}
	rows := unsafe.Slice((*mibTCPRowOwnerPID)(unsafe.Pointer(&buf[4])), count)
	hasLocal := localIP.IsValid() && localIP.Is4()
	hasRemote := remoteIP.IsValid() && remoteIP.Is4() && remotePort != 0
	var wantLocal, wantRemote uint32
	if hasLocal {
		wantLocal = ip4ToUint32(localIP)
	}
	if hasRemote {
		wantRemote = ip4ToUint32(remoteIP)
	}
	var best4PID, bestLocalPID, bestWildPID uint32
	var best4Prio, bestLocalPrio uint8
	for i := range rows {
		row := &rows[i]
		if row.OwningPID == 0 || row.State == mibTCPStateListen {
			continue
		}
		lPort := htons16(uint16(row.LocalPort & 0xFFFF))
		if lPort != localPort {
			continue
		}
		prio := tcpRowStatePriority(row.State)
		if hasLocal && hasRemote && row.LocalAddr == wantLocal && row.RemoteAddr == wantRemote && htons16(uint16(row.RemotePort&0xFFFF)) == remotePort {
			if best4PID == 0 || prio > best4Prio {
				best4PID = row.OwningPID
				best4Prio = prio
			}
			continue
		}
		if hasLocal && row.LocalAddr == wantLocal {
			if bestLocalPID == 0 || prio > bestLocalPrio {
				bestLocalPID = row.OwningPID
				bestLocalPrio = prio
			}
		} else if row.LocalAddr == 0 && bestWildPID == 0 {
			bestWildPID = row.OwningPID
		}
	}
	if best4PID != 0 {
		return best4PID, true
	}
	if bestLocalPID != 0 {
		return bestLocalPID, true
	}
	if bestWildPID != 0 {
		return bestWildPID, true
	}
	return 0, false
}

func refreshTCPTableSnapshot(callerNowNS int64) *tcpTableSnapshot {
	tcpSnapMu.Lock()
	defer tcpSnapMu.Unlock()
	// Coalesce concurrent misses: if another goroutine just refreshed while we waited, reuse it.
	if existing := tcpSnapPtr.Load(); existing != nil && existing.createdNS >= callerNowNS {
		return existing
	}
	if procGetExtendedTCP.Find() != nil {
		return nil
	}
	bufPtr := ipTableBufPool.Get().(*[]byte)
	buf := *bufPtr
	defer func() {
		if cap(buf) <= 512*1024 {
			*bufPtr = buf
			ipTableBufPool.Put(bufPtr)
		}
	}()

	var ret uintptr
	for attempt := 0; attempt < 3; attempt++ {
		size := uint32(len(buf))
		ret, _, _ = procGetExtendedTCP.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, afInet, tcpTableOwnerPIDAll, 0)
		if ret == 0 {
			break
		}
		if ret == errInsufficientBuf && size > 4 {
			buf = make([]byte, size+8192)
			continue
		}
		return nil
	}
	if ret != 0 || len(buf) < 4 {
		return nil
	}
	count := binary.NativeEndian.Uint32(buf[:4])
	rowSize := unsafe.Sizeof(mibTCPRowOwnerPID{})
	if int(4+uintptr(count)*rowSize) > len(buf) {
		count = uint32((uintptr(len(buf)) - 4) / rowSize)
	}
	snap := &tcpTableSnapshot{
		createdNS:    time.Now().UnixNano(),
		by4Tuple:     make(map[tcp4TupleKey]uint32, count),
		byLocal:      make(map[ipPortKey]uint32, count),
		byWildcard:   make(map[uint16]uint32, 32),
		byListenPort: make(map[uint16]uint32, 32),
	}
	rows := unsafe.Slice((*mibTCPRowOwnerPID)(unsafe.Pointer(&buf[4])), count)
	prio4 := make(map[tcp4TupleKey]uint8, count)
	prioLocal := make(map[ipPortKey]uint8, count)
	listenLoopback := make(map[uint16]bool, 32)
	for i := range rows {
		row := &rows[i]
		if row.OwningPID == 0 {
			continue
		}
		lPort := htons16(uint16(row.LocalPort & 0xFFFF))
		if row.State == mibTCPStateListen {
			isLoop := isIPv4LoopbackRaw(row.LocalAddr)
			if row.LocalAddr != 0 && !isLoop {
				// Ignore LAN/VPN-only binds when resolving local 127.0.0.1 listeners.
				continue
			}
			if _, exists := snap.byListenPort[lPort]; !exists || (isLoop && !listenLoopback[lPort]) {
				snap.byListenPort[lPort] = row.OwningPID
				listenLoopback[lPort] = isLoop
			}
			continue
		}
		prio := tcpRowStatePriority(row.State)
		rPort := htons16(uint16(row.RemotePort & 0xFFFF))
		if row.RemoteAddr != 0 && rPort != 0 {
			k4 := tcp4TupleKey{localIP: row.LocalAddr, remoteIP: row.RemoteAddr, localPort: lPort, remotePort: rPort}
			if cur, exists := prio4[k4]; !exists || prio > cur {
				snap.by4Tuple[k4] = row.OwningPID
				prio4[k4] = prio
			}
		}
		if row.LocalAddr != 0 {
			kl := ipPortKey{ip: row.LocalAddr, port: lPort}
			if cur, exists := prioLocal[kl]; !exists || prio > cur {
				snap.byLocal[kl] = row.OwningPID
				prioLocal[kl] = prio
			}
		} else {
			if _, exists := snap.byWildcard[lPort]; !exists {
				snap.byWildcard[lPort] = row.OwningPID
			}
		}
	}
	tcpSnapPtr.Store(snap)
	return snap
}

func lookupUDPInSnapshot(snap *udpTableSnapshot, localIP netip.Addr, localPort uint16) (uint32, bool) {
	if snap == nil {
		return 0, false
	}
	if localIP.IsValid() && localIP.Is4() {
		if pid, ok := snap.byLocal[ipPortKey{ip: ip4ToUint32(localIP), port: localPort}]; ok && pid != 0 {
			return pid, true
		}
	}
	if pid, ok := snap.byWildcard[localPort]; ok && pid != 0 {
		return pid, true
	}
	return 0, false
}

func findUDP4OwnerPID(localIP netip.Addr, localPort uint16) (uint32, bool) {
	nowNS := time.Now().UnixNano()
	if snap := udpSnapPtr.Load(); snap != nil && nowNS-snap.createdNS < int64(socketTableCacheTTL) {
		if pid, ok := lookupUDPInSnapshot(snap, localIP, localPort); ok {
			return pid, true
		}
	}
	snap := refreshUDPTableSnapshot(nowNS)
	return lookupUDPInSnapshot(snap, localIP, localPort)
}

func refreshUDPTableSnapshot(callerNowNS int64) *udpTableSnapshot {
	udpSnapMu.Lock()
	defer udpSnapMu.Unlock()
	if existing := udpSnapPtr.Load(); existing != nil && existing.createdNS >= callerNowNS {
		return existing
	}
	if procGetExtendedUDP.Find() != nil {
		return nil
	}
	bufPtr := ipTableBufPool.Get().(*[]byte)
	buf := *bufPtr
	defer func() {
		if cap(buf) <= 512*1024 {
			*bufPtr = buf
			ipTableBufPool.Put(bufPtr)
		}
	}()

	var ret uintptr
	for attempt := 0; attempt < 3; attempt++ {
		size := uint32(len(buf))
		ret, _, _ = procGetExtendedUDP.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, afInet, udpTableOwnerPID, 0)
		if ret == 0 {
			break
		}
		if ret == errInsufficientBuf && size > 4 {
			buf = make([]byte, size+4096)
			continue
		}
		return nil
	}
	if ret != 0 || len(buf) < 4 {
		return nil
	}
	count := binary.NativeEndian.Uint32(buf[:4])
	rowSize := unsafe.Sizeof(mibUDPRowOwnerPID{})
	if int(4+uintptr(count)*rowSize) > len(buf) {
		count = uint32((uintptr(len(buf)) - 4) / rowSize)
	}
	snap := &udpTableSnapshot{
		createdNS:  time.Now().UnixNano(),
		byLocal:    make(map[ipPortKey]uint32, count),
		byWildcard: make(map[uint16]uint32, 32),
	}
	rows := unsafe.Slice((*mibUDPRowOwnerPID)(unsafe.Pointer(&buf[4])), count)
	for i := range rows {
		row := &rows[i]
		if row.OwningPID == 0 {
			continue
		}
		lPort := htons16(uint16(row.LocalPort & 0xFFFF))
		if row.LocalAddr != 0 {
			kl := ipPortKey{ip: row.LocalAddr, port: lPort}
			if _, exists := snap.byLocal[kl]; !exists {
				snap.byLocal[kl] = row.OwningPID
			}
		} else {
			if _, exists := snap.byWildcard[lPort]; !exists {
				snap.byWildcard[lPort] = row.OwningPID
			}
		}
	}
	udpSnapPtr.Store(snap)
	return snap
}

func resolveProcessInfo(pid uint32) ProcessInfo {
	nowNS := time.Now().UnixNano()
	// Ultra-fast zero-syscall path: active socket owners stay cached for 1.5s
	// before re-verifying process creation time via OpenProcess/GetProcessTimes.
	pidCache.mu.RLock()
	entry, cachedOK := pidCache.entries[pid]
	pidCache.mu.RUnlock()
	if cachedOK && nowNS < entry.fastUntilNS {
		return entry.info
	}

	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		// Cache inaccessible/elevated PIDs briefly so hot lookups don't hammer OpenProcess.
		info := ProcessInfo{PID: pid}
		pidCache.mu.Lock()
		pidCache.entries[pid] = pidCacheEntry{
			info:        info,
			fastUntilNS: nowNS + int64(pidCacheFastTTL),
			expiresNS:   nowNS + int64(pidCacheFastTTL),
		}
		pidCache.mu.Unlock()
		return info
	}
	defer windows.CloseHandle(handle)

	var createTime, exitTime, kernelTime, userTime windows.Filetime
	hasCreateTime := windows.GetProcessTimes(handle, &createTime, &exitTime, &kernelTime, &userTime) == nil

	if cachedOK && hasCreateTime &&
		entry.creationLow == createTime.LowDateTime &&
		entry.creationHi == createTime.HighDateTime &&
		nowNS < entry.expiresNS {
		pidCache.mu.Lock()
		if cur, ok := pidCache.entries[pid]; ok && cur.creationLow == createTime.LowDateTime && cur.creationHi == createTime.HighDateTime {
			cur.fastUntilNS = nowNS + int64(pidCacheFastTTL)
			pidCache.entries[pid] = cur
		}
		pidCache.mu.Unlock()
		return entry.info
	}

	info := ProcessInfo{PID: pid}
	var stackBuf [512]uint16
	size := uint32(len(stackBuf))
	if windows.QueryFullProcessImageName(handle, 0, &stackBuf[0], &size) == nil && size > 0 {
		fullPath := windows.UTF16ToString(stackBuf[:size])
		info.Path = strings.TrimSpace(fullPath)
		info.Name = filepath.Base(info.Path)
	}
	if info.Name == "" {
		return info
	}

	if hasCreateTime {
		pidCache.mu.Lock()
		if len(pidCache.entries) > 1024 {
			for k, v := range pidCache.entries {
				if nowNS > v.expiresNS {
					delete(pidCache.entries, k)
				}
			}
		}
		pidCache.entries[pid] = pidCacheEntry{
			info:        info,
			creationLow: createTime.LowDateTime,
			creationHi:  createTime.HighDateTime,
			fastUntilNS: nowNS + int64(pidCacheFastTTL),
			expiresNS:   nowNS + int64(pidCacheVerifyTTL),
		}
		pidCache.mu.Unlock()
	}
	return info
}
