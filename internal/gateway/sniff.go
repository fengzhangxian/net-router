package gateway

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	maxIPDomainEntries = 8192
	defaultIPDomainTTL = 10 * time.Minute
	sniffPeekTimeout   = 120 * time.Millisecond
	sniffMaxPeekBytes  = 4096 // large enough for Chrome/Edge PQ TLS 1.3 ClientHello (X25519MLKEM768)
)

var sniffBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, sniffMaxPeekBytes)
		return &b
	},
}

type ipDomainEntry struct {
	domain   string
	collided bool
	expires  time.Time
}

// IPDomainCache maps resolved IPv4 addresses back to the queried domain name
// so TCP/UDP flows arriving at the TUN interface know their target domain.
type IPDomainCache struct {
	mu      sync.RWMutex
	entries map[netip.Addr]ipDomainEntry
}

func NewIPDomainCache() *IPDomainCache {
	return &IPDomainCache{entries: make(map[netip.Addr]ipDomainEntry, 256)}
}

func (c *IPDomainCache) Put(ip netip.Addr, domain string, ttl time.Duration) {
	ip = ip.Unmap()
	d := normalizeDomain(domain)
	if !ip.IsValid() || d == "" {
		return
	}
	if ttl < defaultIPDomainTTL {
		ttl = defaultIPDomainTTL
	}
	if ttl > 30*time.Minute {
		ttl = 30 * time.Minute
	}
	now := time.Now()
	c.mu.Lock()
	if len(c.entries) >= maxIPDomainEntries {
		for k, v := range c.entries {
			if now.After(v.expires) || len(c.entries) >= maxIPDomainEntries {
				delete(c.entries, k)
				if len(c.entries) < maxIPDomainEntries-512 {
					break
				}
			}
		}
	}
	collided := false
	if existing, ok := c.entries[ip]; ok && !now.After(existing.expires) {
		collided = existing.collided || existing.domain != d
	}
	c.entries[ip] = ipDomainEntry{domain: d, collided: collided, expires: now.Add(ttl)}
	c.mu.Unlock()
}

func (c *IPDomainCache) Lookup(ip netip.Addr) string {
	d, _ := c.LookupWithCollision(ip)
	return d
}

// LookupWithCollision returns the cached domain and whether multiple distinct
// domains recently resolved to the same IP (e.g. shared CDN edge), signaling
// callers on TLS/HTTP ports to sniff SNI/Host for exact disambiguation.
func (c *IPDomainCache) LookupWithCollision(ip netip.Addr) (string, bool) {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return "", false
	}
	c.mu.RLock()
	entry, ok := c.entries[ip]
	c.mu.RUnlock()
	if !ok || time.Now().After(entry.expires) {
		return "", false
	}
	return entry.domain, entry.collided
}

// prefixedConn replays peeked bytes before reading from the underlying net.Conn,
// while preserving CloseWrite / CloseRead and returning any pooled peek buffer
// once drained or closed (zero per-flow heap copy).
type prefixedConn struct {
	net.Conn
	prefix  []byte
	poolBuf *[]byte
	poolMu  sync.Mutex
}

func (c *prefixedConn) releasePoolBuf() {
	c.poolMu.Lock()
	pb := c.poolBuf
	c.poolBuf = nil
	c.poolMu.Unlock()
	if pb != nil {
		sniffBufPool.Put(pb)
	}
}

func (c *prefixedConn) Read(p []byte) (int, error) {
	c.poolMu.Lock()
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		var pb *[]byte
		if len(c.prefix) == 0 {
			c.prefix = nil
			pb = c.poolBuf
			c.poolBuf = nil
		}
		c.poolMu.Unlock()
		if pb != nil {
			sniffBufPool.Put(pb)
		}
		return n, nil
	}
	c.poolMu.Unlock()
	return c.Conn.Read(p)
}

func (c *prefixedConn) Close() error {
	c.poolMu.Lock()
	c.prefix = nil
	pb := c.poolBuf
	c.poolBuf = nil
	c.poolMu.Unlock()
	if pb != nil {
		sniffBufPool.Put(pb)
	}
	return c.Conn.Close()
}

func (c *prefixedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

func (c *prefixedConn) CloseRead() error {
	if cr, ok := c.Conn.(interface{ CloseRead() error }); ok {
		return cr.CloseRead()
	}
	return errors.ErrUnsupported
}

// sniffTCPDomain peeks the initial client bytes of a TCP connection (with a
// short deadline so server-speaks-first protocols never hang) and extracts
// TLS SNI (including multi-segment PQ TLS 1.3 ClientHellos) or HTTP Host.
// Ownership of the pooled peek buffer transfers into prefixedConn (zero copy).
func sniffTCPDomain(conn net.Conn, dstPort uint16) (string, net.Conn) {
	domain, wrapped, _ := sniffTCPDomainChecked(conn, dstPort)
	return domain, wrapped
}

func sniffTCPDomainChecked(conn net.Conn, dstPort uint16) (string, net.Conn, error) {
	// Skip peeking on well-known server-speaks-first protocols so they connect
	// with zero delay.
	switch dstPort {
	case 21, 22, 25, 110, 143, 1433, 3306, 3389, 5432, 6379, 27017:
		return "", conn, nil
	}
	bufPtr := sniffBufPool.Get().(*[]byte)
	buf := *bufPtr

	deadline := time.Now().Add(sniffPeekTimeout)
	_ = conn.SetReadDeadline(deadline)
	total := 0
	var readErr error
	for total < len(buf) {
		n, err := conn.Read(buf[total:])
		if n > 0 {
			total += n
		}
		readErr = err
		if err != nil {
			break
		}
		// Keep reading fragmented 1-4 byte TLS record headers or multi-segment
		// PQ TLS 1.3 ClientHellos (X25519MLKEM768 ~1.8 KB) until complete.
		if total > 0 && buf[0] == 0x16 {
			if total < 5 {
				continue
			}
			if buf[1] == 0x03 {
				need := 5 + int(binary.BigEndian.Uint16(buf[3:5]))
				if need > len(buf) {
					need = len(buf)
				}
				if total < need {
					continue
				}
			}
		}
		break
	}
	_ = conn.SetReadDeadline(time.Time{})
	if total <= 0 {
		sniffBufPool.Put(bufPtr)
		if readErr != nil && readErr != io.EOF {
			if ne, ok := readErr.(net.Error); !ok || !ne.Timeout() {
				return "", conn, readErr
			}
		}
		return "", conn, nil
	}
	peeked := buf[:total]
	wrapped := &prefixedConn{Conn: conn, prefix: peeked, poolBuf: bufPtr}
	if readErr != nil && readErr != io.EOF {
		if ne, ok := readErr.(net.Error); !ok || !ne.Timeout() {
			wrapped.releasePoolBuf()
			return "", conn, readErr
		}
	}
	if sni := extractTLSSNI(peeked); sni != "" {
		return sni, wrapped, nil
	}
	if host := extractHTTPHost(peeked); host != "" {
		return host, wrapped, nil
	}
	return "", wrapped, nil
}

// extractTLSSNI parses the server_name extension from a TLS ClientHello record.
func extractTLSSNI(rec []byte) string {
	if len(rec) < 43 || rec[0] != 0x16 || rec[1] != 0x03 {
		return ""
	}
	recLen := int(binary.BigEndian.Uint16(rec[3:5]))
	end := min(5+recLen, len(rec))
	hs := rec[5:end]
	if len(hs) < 38 || hs[0] != 0x01 {
		return ""
	}
	pos := 38
	if pos >= len(hs) {
		return ""
	}
	sessLen := int(hs[pos])
	pos += 1 + sessLen
	if pos+2 > len(hs) {
		return ""
	}
	cipherLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2 + cipherLen
	if pos+1 > len(hs) {
		return ""
	}
	compLen := int(hs[pos])
	pos += 1 + compLen
	if pos+2 > len(hs) {
		return ""
	}
	extLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	extEnd := min(pos+extLen, len(hs))
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(hs[pos : pos+2])
		eLen := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		pos += 4
		if pos+eLen > extEnd {
			break
		}
		if extType == 0x0000 && eLen >= 5 { // server_name
			listLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
			p := pos + 2
			listEnd := min(p+listLen, pos+eLen)
			for p+3 <= listEnd {
				nameType := hs[p]
				nameLen := int(binary.BigEndian.Uint16(hs[p+1 : p+3]))
				p += 3
				if p+nameLen > listEnd {
					break
				}
				if nameType == 0x00 {
					host := normalizeDomain(string(hs[p : p+nameLen]))
					if isLikelyHostname(host) {
						return host
					}
				}
				p += nameLen
			}
		}
		pos += eLen
	}
	return ""
}

var httpMethodPrefixes = [...][]byte{
	[]byte("GET "), []byte("POST "), []byte("PUT "), []byte("HEAD "),
	[]byte("DELETE "), []byte("PATCH "), []byte("OPTIONS "), []byte("CONNECT "),
}

// extractHTTPHost parses the Host header from a plaintext HTTP/1.x request in-place
// with zero intermediate slice/string allocations.
func extractHTTPHost(data []byte) string {
	matchedMethod := false
	for i := range httpMethodPrefixes {
		if bytes.HasPrefix(data, httpMethodPrefixes[i]) {
			matchedMethod = true
			break
		}
	}
	if !matchedMethod {
		return ""
	}
	nl := bytes.IndexByte(data, '\n')
	if nl < 0 {
		return ""
	}
	rest := data[nl+1:]
	for lineNum := 0; lineNum < 24 && len(rest) > 0; lineNum++ {
		end := bytes.IndexByte(rest, '\n')
		var line []byte
		if end < 0 {
			line = rest
			rest = nil
		} else {
			line = rest[:end]
			rest = rest[end+1:]
		}
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		if len(line) == 0 {
			break
		}
		if len(line) > 5 &&
			(line[0] == 'H' || line[0] == 'h') &&
			(line[1] == 'o' || line[1] == 'O') &&
			(line[2] == 's' || line[2] == 'S') &&
			(line[3] == 't' || line[3] == 'T') &&
			line[4] == ':' {
			val := bytes.TrimSpace(line[5:])
			if colon := bytes.IndexByte(val, ':'); colon >= 0 {
				val = val[:colon]
			}
			host := normalizeDomain(string(val))
			if isLikelyHostname(host) {
				return host
			}
			return ""
		}
	}
	return ""
}

func isLikelyHostname(s string) bool {
	if s == "" || len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if !((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '.') {
			return false
		}
	}
	return true
}
