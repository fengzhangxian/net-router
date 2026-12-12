package network

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

type darwinHardwarePort struct {
	Port   string
	Device string
	MAC    string
}

type darwinNetworkService struct {
	Order    int
	Name     string
	Port     string
	Device   string
	Disabled bool
}

// parseDarwinHardwarePorts parses the output of `networksetup -listallhardwareports`.
func parseDarwinHardwarePorts(raw string) map[string]darwinHardwarePort {
	out := make(map[string]darwinHardwarePort)
	var cur darwinHardwarePort
	flush := func() {
		if cur.Device != "" {
			out[cur.Device] = cur
		}
		cur = darwinHardwarePort{}
	}
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			flush()
			continue
		}
		switch {
		case strings.HasPrefix(trimmed, "Hardware Port:"):
			flush()
			cur.Port = strings.TrimSpace(strings.TrimPrefix(trimmed, "Hardware Port:"))
		case strings.HasPrefix(trimmed, "Device:"):
			cur.Device = strings.TrimSpace(strings.TrimPrefix(trimmed, "Device:"))
		case strings.HasPrefix(trimmed, "Ethernet Address:"):
			cur.MAC = strings.TrimSpace(strings.TrimPrefix(trimmed, "Ethernet Address:"))
		}
	}
	flush()
	return out
}

// parseDarwinServiceOrder parses `networksetup -listnetworkserviceorder`.
func parseDarwinServiceOrder(raw string) []darwinNetworkService {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	var services []darwinNetworkService
	order := 0
	var cur *darwinNetworkService
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		// Header lines start with "(1) Wi-Fi" or "(*) Thunderbolt Bridge"
		if strings.HasPrefix(trimmed, "(") {
			if closeIdx := strings.IndexByte(trimmed, ')'); closeIdx > 1 {
				token := strings.TrimSpace(trimmed[1:closeIdx])
				rest := strings.TrimSpace(trimmed[closeIdx+1:])
				if token == "*" {
					order++
					services = append(services, darwinNetworkService{
						Order:    order,
						Name:     rest,
						Disabled: true,
					})
					cur = &services[len(services)-1]
					continue
				}
				if _, err := strconv.Atoi(token); err == nil {
					order++
					services = append(services, darwinNetworkService{
						Order: order,
						Name:  rest,
					})
					cur = &services[len(services)-1]
					continue
				}
			}
		}
		// Detail line: "(Hardware Port: Wi-Fi, Device: en0)"
		if cur != nil && strings.HasPrefix(trimmed, "(Hardware Port:") && strings.HasSuffix(trimmed, ")") {
			inner := strings.TrimSuffix(strings.TrimPrefix(trimmed, "("), ")")
			for _, part := range strings.Split(inner, ",") {
				part = strings.TrimSpace(part)
				if strings.HasPrefix(part, "Hardware Port:") {
					cur.Port = strings.TrimSpace(strings.TrimPrefix(part, "Hardware Port:"))
				} else if strings.HasPrefix(part, "Device:") {
					cur.Device = strings.TrimSpace(strings.TrimPrefix(part, "Device:"))
				}
			}
		}
	}
	return services
}

// classifyDarwinAdapter classifies a macOS BSD interface into the product's
// canonical Kind/Tunnel/Loopback/IfType values without hardcoding user names.
func classifyDarwinAdapter(device, hardwarePort string, isLoopback, isPointToPoint bool) (kind string, ifType uint32, tunnel, loopback bool) {
	dev := strings.ToLower(strings.TrimSpace(device))
	port := strings.ToLower(strings.TrimSpace(hardwarePort))

	if isLoopback || strings.HasPrefix(dev, "lo") {
		return "Virtual", ifTypeLoopback, false, true
	}
	// macOS tunnel / VPN / virtual interfaces
	for _, prefix := range []string{"utun", "tun", "tap", "ppp", "ipsec", "wg"} {
		if strings.HasPrefix(dev, prefix) {
			return "Virtual", ifTypeTunnel, true, false
		}
	}
	for _, prefix := range []string{"awdl", "llw", "anpi", "ap", "bridge", "gif", "stf", "xhc", "vhc", "feth", "vmenet", "vmnet"} {
		if strings.HasPrefix(dev, prefix) {
			return "Virtual", ifTypeUnknown, false, false
		}
	}
	if isPointToPoint && port == "" {
		return "Virtual", ifTypeTunnel, true, false
	}

	if strings.Contains(port, "wi-fi") || strings.Contains(port, "wifi") || strings.Contains(port, "airport") {
		return "Wi-Fi", ifTypeWiFi, false, false
	}
	if port != "" {
		if strings.Contains(port, "bridge") || strings.Contains(port, "bluetooth") || strings.Contains(port, "firewire") {
			return "Virtual", ifTypeUnknown, false, false
		}
		return "Ethernet", ifTypeEthernet, false, false
	}
	return "Virtual", ifTypeUnknown, false, false
}

// parseDarwinScutilDNS parses `scutil --dns` output into per-interface DNS
// server lists plus the default (unscoped) resolver servers.
func parseDarwinScutilDNS(raw string) (byDevice map[string][]string, defaultDNS []string) {
	byDevice = make(map[string][]string)
	var curServers []string
	var curIface string
	var curScoped bool
	inResolver := false

	appendUnique := func(dst []string, ip string) []string {
		for _, existing := range dst {
			if existing == ip {
				return dst
			}
		}
		return append(dst, ip)
	}

	flush := func() {
		if !inResolver || len(curServers) == 0 {
			curServers = nil
			curIface = ""
			curScoped = false
			inResolver = false
			return
		}
		if curIface != "" {
			for _, ip := range curServers {
				byDevice[curIface] = appendUnique(byDevice[curIface], ip)
			}
		} else if !curScoped {
			for _, ip := range curServers {
				defaultDNS = appendUnique(defaultDNS, ip)
			}
		}
		curServers = nil
		curIface = ""
		curScoped = false
		inResolver = false
	}

	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "resolver #") {
			flush()
			inResolver = true
			continue
		}
		if strings.HasPrefix(trimmed, "DNS configuration (for scoped queries)") {
			flush()
			continue
		}
		if !inResolver {
			continue
		}
		if strings.HasPrefix(trimmed, "nameserver[") {
			if _, after, ok := strings.Cut(trimmed, ":"); ok {
				ipText := strings.TrimSpace(after)
				if idx := strings.IndexByte(ipText, '%'); idx >= 0 {
					ipText = ipText[:idx]
				}
				if addr, err := netip.ParseAddr(ipText); err == nil {
					curServers = appendUnique(curServers, addr.Unmap().String())
				}
			}
		} else if strings.HasPrefix(trimmed, "if_index :") || strings.HasPrefix(trimmed, "if_index:") {
			// Format: "if_index : 14 (en0)"
			if start := strings.IndexByte(trimmed, '('); start >= 0 {
				if end := strings.IndexByte(trimmed[start+1:], ')'); end > 0 {
					curIface = strings.TrimSpace(trimmed[start+1 : start+1+end])
				}
			}
		} else if strings.HasPrefix(trimmed, "flags") && strings.Contains(trimmed, "Scoped") {
			curScoped = true
		}
	}
	flush()
	return byDevice, defaultDNS
}

// parseDarwinIPv4Destination expands BSD/macOS abbreviated netstat destinations
// (e.g. "default", "10.80/16", "192.168.1", "10/8", "127.0.0.1") into canonical
// masked IPv4 CIDR prefixes.
func parseDarwinIPv4Destination(dest string, hostFlag bool) (netip.Prefix, bool) {
	dest = strings.TrimSpace(dest)
	if dest == "" {
		return netip.Prefix{}, false
	}
	if dest == "default" {
		return netip.PrefixFrom(netip.AddrFrom4([4]byte{}), 0), true
	}
	prefixBits := -1
	addrPart := dest
	if base, bitsStr, hasSlash := strings.Cut(dest, "/"); hasSlash {
		bits, err := strconv.Atoi(bitsStr)
		if err != nil || bits < 0 || bits > 32 {
			return netip.Prefix{}, false
		}
		prefixBits = bits
		addrPart = base
	}
	octets := strings.Split(addrPart, ".")
	if len(octets) < 1 || len(octets) > 4 {
		return netip.Prefix{}, false
	}
	var bytes4 [4]byte
	for i, part := range octets {
		v, err := strconv.Atoi(part)
		if err != nil || v < 0 || v > 255 {
			return netip.Prefix{}, false
		}
		bytes4[i] = byte(v)
	}
	if prefixBits < 0 {
		if hostFlag || len(octets) == 4 {
			prefixBits = 32
		} else {
			prefixBits = len(octets) * 8
		}
	}
	addr := netip.AddrFrom4(bytes4)
	return netip.PrefixFrom(addr, prefixBits).Masked(), true
}

// parseDarwinIPv6Destination parses a macOS `netstat -rn -f inet6` destination
// (e.g. "default", "fe80::%en0/64", "::1", "2001:db8::/32").
func parseDarwinIPv6Destination(dest string, hostFlag bool) (netip.Prefix, bool) {
	dest = strings.TrimSpace(dest)
	if dest == "" {
		return netip.Prefix{}, false
	}
	if dest == "default" {
		return netip.PrefixFrom(netip.IPv6Unspecified(), 0), true
	}
	bits := 128
	addrPart := dest
	if base, bitsStr, hasSlash := strings.Cut(dest, "/"); hasSlash {
		parsedBits, err := strconv.Atoi(bitsStr)
		if err != nil || parsedBits < 0 || parsedBits > 128 {
			return netip.Prefix{}, false
		}
		bits = parsedBits
		addrPart = base
	} else if !hostFlag {
		bits = 128
	}
	if idx := strings.IndexByte(addrPart, '%'); idx >= 0 {
		addrPart = addrPart[:idx]
	}
	addr, err := netip.ParseAddr(addrPart)
	if err != nil || !addr.Is6() {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, bits).Masked(), true
}

// parseDarwinNetstatRoutes parses `netstat -rn -f inet` (ipv6=false) or
// `netstat -rn -f inet6` (ipv6=true) into normalized Route entries.
func parseDarwinNetstatRoutes(raw string, ipv6 bool, byDevice map[string]Adapter) []Route {
	var routes []Route
	seen := make(map[string]struct{})
	inTable := false
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 4 {
			continue
		}
		if fields[0] == "Destination" && fields[1] == "Gateway" {
			inTable = true
			continue
		}
		if !inTable {
			continue
		}
		destStr, gwStr, flags, iface := fields[0], fields[1], fields[2], fields[3]
		if !strings.Contains(flags, "U") {
			continue
		}
		// Skip cloned ARP/NDP host entries (flags containing 'W' or link-layer MAC gateways)
		// that clutter the table, while preserving on-link subnet/interface routes.
		if strings.Contains(flags, "W") && !strings.Contains(flags, "G") {
			continue
		}
		hostFlag := strings.Contains(flags, "H")

		var prefix netip.Prefix
		var ok bool
		if ipv6 {
			prefix, ok = parseDarwinIPv6Destination(destStr, hostFlag)
		} else {
			prefix, ok = parseDarwinIPv4Destination(destStr, hostFlag)
		}
		if !ok {
			continue
		}

		nextHop := "0.0.0.0"
		if ipv6 {
			nextHop = "::"
		}
		if !strings.HasPrefix(gwStr, "link#") && gwStr != "lo0" && !strings.Contains(gwStr, ":") || (ipv6 && strings.Contains(gwStr, ":") && !strings.HasPrefix(gwStr, "link#")) {
			cleanGW := gwStr
			if idx := strings.IndexByte(cleanGW, '%'); idx >= 0 {
				cleanGW = cleanGW[:idx]
			}
			if addr, err := netip.ParseAddr(cleanGW); err == nil {
				if (!ipv6 && addr.Is4()) || (ipv6 && addr.Is6()) {
					nextHop = addr.Unmap().String()
				}
			}
		}

		adapter, known := byDevice[iface]
		if !known {
			continue
		}
		// Compute deterministic route metric: scoped/non-primary default routes
		// (flagged 'I' on macOS) get a slightly higher metric than the primary
		// default route, and every route inherits its adapter's service metric.
		metric := adapter.Metric
		if prefix.Bits() == 0 && strings.Contains(flags, "I") {
			metric += 20
		}
		r := Route{
			InterfaceID:   adapter.ID,
			InterfaceName: adapter.Name,
			LUID:          adapter.LUID,
			Prefix:        prefix.String(),
			NextHop:       nextHop,
			Metric:        metric,
		}
		key := fmt.Sprintf("%s|%s|%s", r.InterfaceID, r.Prefix, r.NextHop)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		routes = append(routes, r)
	}
	sortRoutes(routes)
	return routes
}

// ParseDarwinNetstatBytes parses `netstat -ibn` output into per-interface
// cumulative Ibytes + Obytes counters for live topology traffic pulses.
func ParseDarwinNetstatBytes(raw string) map[string]uint64 {
	totals := make(map[string]uint64)
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	ibytesCol, obytesCol := -1, -1
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) < 7 {
			continue
		}
		if fields[0] == "Name" && fields[1] == "Mtu" {
			ibytesCol, obytesCol = -1, -1
			for i, col := range fields {
				if col == "Ibytes" {
					ibytesCol = i
				} else if col == "Obytes" {
					obytesCol = i
				}
			}
			continue
		}
		if ibytesCol < 0 || obytesCol < 0 {
			continue
		}
		// Only count `<Link#...>` rows to avoid double-counting per-IP rows.
		if len(fields) < 3 || !strings.HasPrefix(fields[2], "<Link#") {
			continue
		}
		name := strings.TrimSuffix(fields[0], "*")
		// Note: when an interface has no MAC address (e.g. utun0, lo0), the Address
		// column is absent, shifting Ibytes/Obytes left by 1 relative to the header!
		offset := 0
		if len(fields) == obytesCol || (len(fields) > obytesCol-1 && len(fields) < obytesCol+1) {
			offset = -1
		}
		// Check if column 3 looks like a MAC/address or a packet count.
		// Typical macOS header: Name(0) Mtu(1) Network(2) Address(3) Ipkts(4) Ierrs(5) Ibytes(6) Opkts(7) Oerrs(8) Obytes(9) Coll(10)
		// Without Address:      Name(0) Mtu(1) Network(2) Ipkts(3)   Ierrs(4) Ibytes(5) Opkts(6)  Oerrs(7) Obytes(8) Coll(9)
		if offset == 0 && len(fields) >= 4 {
			if _, err := strconv.ParseUint(fields[3], 10, 64); err == nil && len(fields) <= obytesCol+1 {
				// Column 3 is numeric (Ipkts), meaning Address column was omitted.
				offset = -1
			}
		}
		ic, oc := ibytesCol+offset, obytesCol+offset
		if ic < 0 || oc < 0 || oc >= len(fields) || ic >= len(fields) {
			continue
		}
		inBytes, err1 := strconv.ParseUint(fields[ic], 10, 64)
		outBytes, err2 := strconv.ParseUint(fields[oc], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		sum := inBytes + outBytes
		if sum > totals[name] {
			totals[name] = sum
		}
	}
	return totals
}
