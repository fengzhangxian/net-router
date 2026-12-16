package netmon

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strings"
)

type parsedPacket struct {
	Proto   uint8
	SrcIP   netip.Addr
	SrcPort uint16
	DstIP   netip.Addr
	DstPort uint16
	Payload []byte
}

// parseRawPacket extracts IPv4/IPv6 + TCP/UDP 5-tuple and L4 payload from a raw
// Ethernet, 802.1Q VLAN, or raw L3 IP (TUN/VPN) packet fragment with zero heap allocations.
func parseRawPacket(pkt []byte) (parsedPacket, bool) {
	if len(pkt) < 20 {
		return parsedPacket{}, false
	}

	var ipPkt []byte
	if len(pkt) >= 34 {
		etherType := binary.BigEndian.Uint16(pkt[12:14])
		switch etherType {
		case 0x0800, 0x86DD:
			ipPkt = pkt[14:]
		case 0x8100:
			if len(pkt) >= 38 {
				inner := binary.BigEndian.Uint16(pkt[16:18])
				if inner == 0x0800 || inner == 0x86DD {
					ipPkt = pkt[18:]
				}
			}
		}
	}
	if ipPkt == nil {
		ver := pkt[0] >> 4
		if ver == 4 || ver == 6 {
			ipPkt = pkt
		} else {
			return parsedPacket{}, false
		}
	}

	var out parsedPacket
	var l4Proto byte
	var l4 []byte

	switch ipPkt[0] >> 4 {
	case 4:
		if len(ipPkt) < 20 {
			return parsedPacket{}, false
		}
		ihl := int(ipPkt[0]&0x0F) * 4
		if ihl < 20 || ihl > len(ipPkt) {
			return parsedPacket{}, false
		}
		totalLen := int(binary.BigEndian.Uint16(ipPkt[2:4]))
		if totalLen >= ihl && totalLen < len(ipPkt) {
			ipPkt = ipPkt[:totalLen]
		}
		l4Proto = ipPkt[9]
		l4 = ipPkt[ihl:]
		if l4Proto != 6 && l4Proto != 17 {
			return parsedPacket{}, false
		}
		out.SrcIP = netip.AddrFrom4([4]byte{ipPkt[12], ipPkt[13], ipPkt[14], ipPkt[15]})
		out.DstIP = netip.AddrFrom4([4]byte{ipPkt[16], ipPkt[17], ipPkt[18], ipPkt[19]})
	case 6:
		if len(ipPkt) < 40 {
			return parsedPacket{}, false
		}
		l4Proto = ipPkt[6]
		l4 = ipPkt[40:]
		if l4Proto != 6 && l4Proto != 17 {
			return parsedPacket{}, false
		}
		var s6, d6 [16]byte
		copy(s6[:], ipPkt[8:24])
		copy(d6[:], ipPkt[24:40])
		out.SrcIP = netip.AddrFrom16(s6).Unmap()
		out.DstIP = netip.AddrFrom16(d6).Unmap()
	default:
		return parsedPacket{}, false
	}

	switch l4Proto {
	case 6: // TCP
		if len(l4) < 20 {
			return parsedPacket{}, false
		}
		dataOff := int(l4[12]>>4) * 4
		if dataOff < 20 || dataOff >= len(l4) {
			return parsedPacket{}, false
		}
		out.Proto = protoTCP
		out.SrcPort = binary.BigEndian.Uint16(l4[0:2])
		out.DstPort = binary.BigEndian.Uint16(l4[2:4])
		out.Payload = l4[dataOff:]
		return out, true
	case 17: // UDP
		if len(l4) < 8 {
			return parsedPacket{}, false
		}
		out.Proto = protoUDP
		out.SrcPort = binary.BigEndian.Uint16(l4[0:2])
		out.DstPort = binary.BigEndian.Uint16(l4[2:4])
		out.Payload = l4[8:]
		return out, true
	default:
		return parsedPacket{}, false
	}
}

// parseTLSSNI extracts the plaintext server_name (SNI) from a TLS ClientHello record.
func parseTLSSNI(rec []byte) string {
	if len(rec) < 43 || rec[0] != 0x16 || rec[1] != 0x03 {
		return ""
	}
	recLen := int(binary.BigEndian.Uint16(rec[3:5]))
	end := 5 + recLen
	if end > len(rec) {
		end = len(rec)
	}
	hs := rec[5:end]
	if len(hs) < 38 || hs[0] != 0x01 { // ClientHello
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
	if pos >= len(hs) {
		return ""
	}
	compLen := int(hs[pos])
	pos += 1 + compLen
	if pos+2 > len(hs) {
		return ""
	}
	extTotalLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotalLen
	if extEnd > len(hs) {
		extEnd = len(hs)
	}
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(hs[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			break
		}
		if extType == 0x0000 && extLen >= 5 { // server_name
			listLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
			p := pos + 2
			listEnd := p + listLen
			if listEnd > pos+extLen {
				listEnd = pos + extLen
			}
			for p+3 <= listEnd {
				nameType := hs[p]
				nameLen := int(binary.BigEndian.Uint16(hs[p+1 : p+3]))
				p += 3
				if p+nameLen > listEnd {
					break
				}
				if nameType == 0x00 {
					return normalizeDomainBytes(hs[p : p+nameLen])
				}
				p += nameLen
			}
		}
		pos += extLen
	}
	return ""
}

// parseHTTPHost extracts the Host header from a plaintext HTTP/1.x request
// using a zero-allocation line scan with O(1) first-byte pre-filtering.
func parseHTTPHost(p []byte) string {
	if len(p) < 16 {
		return ""
	}
	// Fast first-byte reject for 99% of encrypted/binary TCP payloads.
	switch p[0] {
	case 'G':
		if p[1] != 'E' || p[2] != 'T' || p[3] != ' ' {
			return ""
		}
	case 'P':
		if !((p[1] == 'O' && p[2] == 'S' && p[3] == 'T' && p[4] == ' ') ||
			(p[1] == 'U' && p[2] == 'T' && p[3] == ' ') ||
			(p[1] == 'A' && p[2] == 'T' && p[3] == 'C' && p[4] == 'H' && p[5] == ' ')) {
			return ""
		}
	case 'H':
		if p[1] != 'E' || p[2] != 'A' || p[3] != 'D' || p[4] != ' ' {
			return ""
		}
	case 'D':
		if len(p) < 7 || p[1] != 'E' || p[2] != 'L' || p[3] != 'E' || p[4] != 'T' || p[5] != 'E' || p[6] != ' ' {
			return ""
		}
	case 'O':
		if len(p) < 8 || p[1] != 'P' || p[2] != 'T' || p[3] != 'I' || p[4] != 'O' || p[5] != 'N' || p[6] != 'S' || p[7] != ' ' {
			return ""
		}
	case 'C':
		if len(p) < 8 || p[1] != 'O' || p[2] != 'N' || p[3] != 'N' || p[4] != 'E' || p[5] != 'C' || p[6] != 'T' || p[7] != ' ' {
			return ""
		}
	default:
		return ""
	}

	if len(p) > 2048 {
		p = p[:2048]
	}
	// Skip request line.
	nl := bytes.IndexByte(p, '\n')
	if nl < 0 || nl+1 >= len(p) {
		return ""
	}
	rest := p[nl+1:]
	for len(rest) > 0 {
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
			val := line[5:]
			for len(val) > 0 && (val[0] == ' ' || val[0] == '\t') {
				val = val[1:]
			}
			for len(val) > 0 && (val[len(val)-1] == ' ' || val[len(val)-1] == '\t') {
				val = val[:len(val)-1]
			}
			if len(val) == 0 || val[0] == '[' {
				return ""
			}
			if colon := bytes.IndexByte(val, ':'); colon > 0 {
				val = val[:colon]
			}
			return normalizeDomainBytes(val)
		}
	}
	return ""
}

// skipDNSName advances past a wire-format DNS name (including compression pointers)
// with zero allocations.
func skipDNSName(msg []byte, off int) (int, bool) {
	for steps := 0; steps < 64 && off < len(msg); steps++ {
		l := int(msg[off])
		if l == 0 {
			return off + 1, true
		}
		if l&0xC0 == 0xC0 {
			if off+1 >= len(msg) {
				return off, false
			}
			return off + 2, true
		}
		if l > 63 {
			return off, false
		}
		off += 1 + l
	}
	return off, false
}

func parseDNSName(msg []byte, off int) (string, int, bool) {
	var buf [256]byte
	n := 0
	jumped := false
	origOff := off
	for steps := 0; steps < 64 && off < len(msg); steps++ {
		l := int(msg[off])
		if l == 0 {
			if !jumped {
				origOff = off + 1
			}
			return normalizeDomainBytes(buf[:n]), origOff, true
		}
		if l&0xC0 == 0xC0 {
			if off+1 >= len(msg) {
				return "", off, false
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3FFF)
			if ptr >= len(msg) {
				return "", off, false
			}
			if !jumped {
				origOff = off + 2
				jumped = true
			}
			off = ptr
			continue
		}
		if l > 63 {
			return "", off, false
		}
		off++
		if off+l > len(msg) || n+l+1 >= len(buf) {
			return "", off, false
		}
		if n > 0 {
			buf[n] = '.'
			n++
		}
		copy(buf[n:], msg[off:off+l])
		n += l
		off += l
	}
	return "", off, false
}

// parseDNSResponse parses a raw DNS wire response (UDP/53) and extracts the
// queried domain name together with all A/AAAA answer addresses.
func parseDNSResponse(msg []byte) (string, []netip.Addr) {
	if len(msg) < 12 {
		return "", nil
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&0x8000 == 0 { // must be QR=1 (response)
		return "", nil
	}
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))
	if qdCount == 0 || anCount == 0 {
		return "", nil
	}
	off := 12
	var qname string
	for i := 0; i < qdCount; i++ {
		if i == 0 {
			name, next, ok := parseDNSName(msg, off)
			if !ok || next+4 > len(msg) {
				return "", nil
			}
			qname = name
			off = next + 4
		} else {
			next, ok := skipDNSName(msg, off)
			if !ok || next+4 > len(msg) {
				return "", nil
			}
			off = next + 4
		}
	}
	if qname == "" {
		return "", nil
	}
	var stackIPs [8]netip.Addr
	ips := stackIPs[:0]
	for i := 0; i < anCount && off < len(msg); i++ {
		next, ok := skipDNSName(msg, off)
		if !ok || next+10 > len(msg) {
			break
		}
		rtype := binary.BigEndian.Uint16(msg[next : next+2])
		rdlen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		rdataStart := next + 10
		if rdataStart+rdlen > len(msg) {
			break
		}
		switch {
		case rtype == 1 && rdlen == 4:
			ips = append(ips, netip.AddrFrom4([4]byte{
				msg[rdataStart], msg[rdataStart+1], msg[rdataStart+2], msg[rdataStart+3],
			}))
		case rtype == 28 && rdlen == 16:
			var a6 [16]byte
			copy(a6[:], msg[rdataStart:rdataStart+16])
			ips = append(ips, netip.AddrFrom16(a6).Unmap())
		}
		off = rdataStart + rdlen
	}
	if len(ips) == 0 {
		return qname, nil
	}
	out := make([]netip.Addr, len(ips))
	copy(out, ips)
	return qname, out
}

// extractIPsFromDNSResult parses Windows DNS-Client ETW QueryResults strings
// such as "type: 5 cdn.example.com;::ffff:1.2.3.4;5.6.7.8;" without strings.Split.
func extractIPsFromDNSResult(res string) []netip.Addr {
	if len(res) == 0 {
		return nil
	}
	var stackIPs [8]netip.Addr
	ips := stackIPs[:0]
	for len(res) > 0 {
		var tok string
		if idx := strings.IndexByte(res, ';'); idx >= 0 {
			tok = res[:idx]
			res = res[idx+1:]
		} else {
			tok = res
			res = ""
		}
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if sp := strings.LastIndexAny(tok, " \t"); sp >= 0 {
			tok = strings.TrimSpace(tok[sp+1:])
		}
		if len(tok) < 2 {
			continue
		}
		// Quick reject non-IP tokens (e.g. CNAME hostnames without colons and starting with a letter).
		c0 := tok[0]
		if (c0 < '0' || c0 > '9') && c0 != ':' && strings.IndexByte(tok, ':') < 0 {
			continue
		}
		if addr, err := netip.ParseAddr(tok); err == nil {
			ips = append(ips, addr.Unmap())
		}
	}
	if len(ips) == 0 {
		return nil
	}
	out := make([]netip.Addr, len(ips))
	copy(out, ips)
	return out
}

// normalizeDomainBytes validates, lowercases, and trims trailing dots/whitespace
// into a single string allocation.
func normalizeDomainBytes(raw []byte) string {
	for len(raw) > 0 && (raw[0] == ' ' || raw[0] == '\t') {
		raw = raw[1:]
	}
	for len(raw) > 0 && (raw[len(raw)-1] == ' ' || raw[len(raw)-1] == '\t' || raw[len(raw)-1] == '.') {
		raw = raw[:len(raw)-1]
	}
	if len(raw) == 0 || len(raw) > 253 {
		return ""
	}
	var buf [256]byte
	hasAlpha := false
	for i, c := range raw {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
			hasAlpha = true
		} else if c >= 'a' && c <= 'z' {
			hasAlpha = true
		} else if !((c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_') {
			return ""
		}
		buf[i] = c
	}
	s := string(buf[:len(raw)])
	// Only numeric/hex-dot strings could possibly be literal IP addresses.
	if !hasAlpha {
		if _, err := netip.ParseAddr(s); err == nil {
			return ""
		}
	}
	return s
}

// normalizeDomain sanitizes a candidate domain name and rejects literal IPs or
// malformed strings.
func normalizeDomain(raw string) string {
	s := strings.TrimSpace(raw)
	for len(s) > 0 && s[len(s)-1] == '.' {
		s = s[:len(s)-1]
	}
	if len(s) == 0 || len(s) > 253 {
		return ""
	}
	hasAlpha := false
	needLower := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			hasAlpha = true
			needLower = true
		} else if c >= 'a' && c <= 'z' {
			hasAlpha = true
		} else if !((c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_') {
			return ""
		}
	}
	if needLower {
		var buf [256]byte
		for i := 0; i < len(s); i++ {
			c := s[i]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			buf[i] = c
		}
		s = string(buf[:len(s)])
	}
	if !hasAlpha {
		if _, err := netip.ParseAddr(s); err == nil {
			return ""
		}
	}
	return s
}

// parseHostsContent extracts static IP -> domain mappings from an OS hosts file.
func parseHostsContent(content string) map[netip.Addr]string {
	out := make(map[netip.Addr]string)
	for _, line := range strings.Split(content, "\n") {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ip, err := netip.ParseAddr(fields[0])
		if err != nil {
			continue
		}
		ip = ip.Unmap()
		if ip.IsLoopback() || ip.IsUnspecified() {
			continue
		}
		if dom := normalizeDomain(fields[1]); dom != "" {
			out[ip] = dom
		}
	}
	return out
}

// parseDisplayDNSOutput parses `ipconfig /displaydns` output in a locale-agnostic
// way by associating every A/AAAA IP address under a `--------` section header
// with that section's original queried domain name (preserving the pre-CNAME host).
func parseDisplayDNSOutput(content string) map[string][]netip.Addr {
	out := make(map[string][]netip.Addr)
	lines := strings.Split(content, "\n")
	var currentDomain string
	var prevLine string
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if len(line) >= 8 && strings.Trim(line, "-") == "" {
			dom := normalizeDomain(prevLine)
			if strings.HasSuffix(dom, ".in-addr.arpa") || strings.HasSuffix(dom, ".ip6.arpa") {
				dom = ""
			}
			currentDomain = dom
			prevLine = ""
			continue
		}
		if currentDomain != "" {
			if idx := strings.IndexByte(line, ':'); idx >= 0 {
				val := strings.TrimSpace(line[idx+1:])
				if addr, err := netip.ParseAddr(val); err == nil {
					addr = addr.Unmap()
					if !addr.IsLoopback() && !addr.IsUnspecified() && !addr.IsMulticast() {
						out[currentDomain] = append(out[currentDomain], addr)
					}
				}
			}
		}
		prevLine = line
	}
	return out
}
