package netmon

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strings"
)

type parsedPacket struct {
	Proto   string
	SrcIP   netip.Addr
	SrcPort uint16
	DstIP   netip.Addr
	DstPort uint16
	Payload []byte
}

// parseRawPacket extracts IPv4/IPv6 + TCP/UDP 5-tuple and L4 payload from a raw
// Ethernet, 802.1Q VLAN, or raw L3 IP (TUN/VPN) packet fragment.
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
		out.SrcIP, _ = netip.AddrFromSlice(ipPkt[12:16])
		out.DstIP, _ = netip.AddrFromSlice(ipPkt[16:20])
		l4 = ipPkt[ihl:]
	case 6:
		if len(ipPkt) < 40 {
			return parsedPacket{}, false
		}
		l4Proto = ipPkt[6]
		out.SrcIP, _ = netip.AddrFromSlice(ipPkt[8:24])
		out.DstIP, _ = netip.AddrFromSlice(ipPkt[24:40])
		l4 = ipPkt[40:]
	default:
		return parsedPacket{}, false
	}

	out.SrcIP = out.SrcIP.Unmap()
	out.DstIP = out.DstIP.Unmap()
	if !out.SrcIP.IsValid() || !out.DstIP.IsValid() {
		return parsedPacket{}, false
	}

	switch l4Proto {
	case 6: // TCP
		if len(l4) < 20 {
			return parsedPacket{}, false
		}
		out.Proto = "TCP"
		out.SrcPort = binary.BigEndian.Uint16(l4[0:2])
		out.DstPort = binary.BigEndian.Uint16(l4[2:4])
		dataOff := int(l4[12]>>4) * 4
		if dataOff < 20 || dataOff > len(l4) {
			return parsedPacket{}, false
		}
		out.Payload = l4[dataOff:]
		return out, true
	case 17: // UDP
		if len(l4) < 8 {
			return parsedPacket{}, false
		}
		out.Proto = "UDP"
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
					return normalizeDomain(string(hs[p : p+nameLen]))
				}
				p += nameLen
			}
		}
		pos += extLen
	}
	return ""
}

var httpMethodPrefixes = [][]byte{
	[]byte("GET "), []byte("POST "), []byte("HEAD "),
	[]byte("PUT "), []byte("DELETE "), []byte("OPTIONS "),
	[]byte("PATCH "), []byte("CONNECT "),
}

// parseHTTPHost extracts the Host header from a plaintext HTTP/1.x request.
func parseHTTPHost(p []byte) string {
	matched := false
	for _, pre := range httpMethodPrefixes {
		if bytes.HasPrefix(p, pre) {
			matched = true
			break
		}
	}
	if !matched {
		return ""
	}
	if len(p) > 2048 {
		p = p[:2048]
	}
	lines := bytes.Split(p, []byte("\r\n"))
	for _, line := range lines[1:] {
		if len(line) == 0 {
			break
		}
		if len(line) > 5 && bytes.EqualFold(line[:5], []byte("Host:")) {
			h := strings.TrimSpace(string(line[5:]))
			// Strip optional :port (handling IPv6 bracket notation safely).
			if strings.HasPrefix(h, "[") {
				return ""
			}
			if idx := strings.IndexByte(h, ':'); idx > 0 {
				h = h[:idx]
			}
			return normalizeDomain(h)
		}
	}
	return ""
}

func parseDNSName(msg []byte, off int) (string, int, bool) {
	var labels []string
	jumped := false
	origOff := off
	for steps := 0; steps < 64 && off < len(msg); steps++ {
		l := int(msg[off])
		if l == 0 {
			if !jumped {
				origOff = off + 1
			}
			return strings.Join(labels, "."), origOff, true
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
		if off+l > len(msg) {
			return "", off, false
		}
		labels = append(labels, string(msg[off:off+l]))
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
		name, next, ok := parseDNSName(msg, off)
		if !ok || next+4 > len(msg) {
			return "", nil
		}
		if i == 0 {
			qname = normalizeDomain(name)
		}
		off = next + 4
	}
	var ips []netip.Addr
	for i := 0; i < anCount && off < len(msg); i++ {
		_, next, ok := parseDNSName(msg, off)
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
			if addr, ok := netip.AddrFromSlice(msg[rdataStart : rdataStart+4]); ok {
				ips = append(ips, addr.Unmap())
			}
		case rtype == 28 && rdlen == 16:
			if addr, ok := netip.AddrFromSlice(msg[rdataStart : rdataStart+16]); ok {
				ips = append(ips, addr.Unmap())
			}
		}
		off = rdataStart + rdlen
	}
	return qname, ips
}

// extractIPsFromDNSResult parses Windows DNS-Client ETW QueryResults strings
// such as "type: 5 cdn.example.com;::ffff:1.2.3.4;5.6.7.8;".
func extractIPsFromDNSResult(res string) []netip.Addr {
	if strings.TrimSpace(res) == "" {
		return nil
	}
	var ips []netip.Addr
	for _, tok := range strings.Split(res, ";") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if idx := strings.LastIndexAny(tok, " \t"); idx >= 0 {
			tok = strings.TrimSpace(tok[idx+1:])
		}
		if addr, err := netip.ParseAddr(tok); err == nil {
			ips = append(ips, addr.Unmap())
		}
	}
	return ips
}

// normalizeDomain sanitizes a candidate domain name and rejects literal IPs or
// malformed strings.
func normalizeDomain(raw string) string {
	s := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if s == "" || len(s) > 253 {
		return ""
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' {
			continue
		}
		return ""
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
