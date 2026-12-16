package gateway

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	DefaultAdapterName = "NetRouter"
	DefaultTunnelCIDR  = "198.19.254.1/30"
	DefaultTunnelPeer  = "198.19.254.2"
	DefaultNRPTDNSIP   = "127.0.0.53"
	DefaultMTU         = 1500
	NRPTCommentTag     = "NetRouter-Gateway"
	DefaultNRPTGUID    = "{6E657472-6F75-7465-722D-676174657701}"
)

// AdapterBinding holds the OS-level interface identifiers needed to bind
// outbound sockets cleanly onto a specific physical NIC or VPN tunnel.
type AdapterBinding struct {
	ID         string
	Name       string
	Index      uint32
	LUID       uint64
	LocalIP    netip.Addr
	DNSServers []string
	IsTunnel   bool
	IsProxyTUN bool
}

func (a AdapterBinding) Valid() bool {
	return a.Index > 0 && a.LocalIP.IsValid() && a.LocalIP.Is4()
}

type ProgramRule struct {
	ID            string
	Process       string
	Path          string
	Mode          string // "direct" or "proxy"
	TargetAdapter AdapterBinding
	OfflineReject bool
	matchedLabel  string
	reasonLabel   string
}

type DomainRule struct {
	ID              string
	Target          string // domain suffix or IP/CIDR
	Kind            string // "domain" or "ip"
	Mode            string // "direct" or "proxy"
	parsedPrefix    netip.Prefix
	hasParsedPrefix bool
	matchedLabel    string
}

type RouteRule struct {
	ID              string
	Match           string // domain suffix or IP/CIDR
	Kind            string // "domain" or "ip"
	DNS             string // optional dedicated DNS server for domain resolution
	TargetAdapter   AdapterBinding
	OfflineReject   bool
	parsedPrefix    netip.Prefix
	hasParsedPrefix bool
	matchedLabel    string
	reasonLabel     string
}

// PolicySnapshot is an immutable routing policy swapped atomically whenever
// rules, network adapters, or upstream proxy state change.
type PolicySnapshot struct {
	Mode                   string // "split", "wired", "wifi"
	SelfPID                uint32
	DirectNIC              AdapterBinding
	ProxyUplinkNIC         AdapterBinding
	ProxyTUNAdapter        AdapterBinding // optional external proxy TUN (e.g. FlClash) for portless TUN-to-TUN fallback
	UpstreamProxyAddr      string         // e.g. "127.0.0.1:7890" (SOCKS5)
	UpstreamProxyPort      uint16
	UpstreamProxyPIDs      map[uint32]bool
	ExemptProxyProcesses   map[string]bool // lowercase basenames exempted from proxy loop
	VPNProcesses           map[string]bool // lowercase basenames of VPN transport daemons
	DirectDNSBypassDomains map[string]bool // lowercase proxy/VPN server hostnames resolved directly via uplink
	FakeIPRanges           []netip.Prefix  // extra fake-IP ranges beyond built-in 198.18.0.0/15
	ProgramRules           []ProgramRule
	DomainRules            []DomainRule
	RouteRules             []RouteRule
	DirectDNSServers       []string // host:port UDP/TCP DNS servers for direct/VPN domains
	ProxyDNSServers        []string // host:port TCP DNS servers queried over UpstreamProxyAddr
	DirectByDefault        bool
	ManagedDNSPrepare      func(ctx context.Context, domain string, ips []netip.Addr, ttl time.Duration) error

	// Compiled read-only lookup indexes built once in Prepare() for O(1)/O(labels)
	// lock-free, zero-allocation hot-path evaluation regardless of rule count.
	prepared             bool
	programByPath        map[string]int
	programByName        map[string]int
	routeDomainIndex     map[string]int
	policyDomainIndex    map[string]int
	routeIPv4Index       ipv4PrefixIndex
	policyIPv4Index      ipv4PrefixIndex
	dnsPolicyFingerprint string
}

// ipv4PrefixIndex performs longest-prefix CIDR matching in O(distinct prefix
// lengths) with zero allocations, scaling cleanly to tens of thousands of rules.
type ipv4PrefixIndex struct {
	lengths []uint8          // sorted descending (e.g. [32, 24, 16])
	tables  [33]map[uint32]int // masked host-order IPv4 -> rule index
}

var ipv4PrefixMasks = func() [33]uint32 {
	var m [33]uint32
	m[0] = 0
	for bits := 1; bits <= 32; bits++ {
		m[bits] = ^uint32(0) << (32 - bits)
	}
	return m
}()

func ipv4AddrToHostUint32(ip netip.Addr) uint32 {
	a := ip.As4()
	return binary.BigEndian.Uint32(a[:])
}

func (idx *ipv4PrefixIndex) add(p netip.Prefix, ruleIdx int) {
	if !p.IsValid() || !p.Addr().Is4() {
		return
	}
	bits := p.Bits()
	if bits < 0 || bits > 32 {
		return
	}
	if idx.tables[bits] == nil {
		idx.tables[bits] = make(map[uint32]int, 16)
		idx.lengths = append(idx.lengths, uint8(bits))
	}
	key := ipv4AddrToHostUint32(p.Masked().Addr()) & ipv4PrefixMasks[bits]
	if _, exists := idx.tables[bits][key]; !exists {
		idx.tables[bits][key] = ruleIdx
	}
}

func (idx *ipv4PrefixIndex) finalize() {
	if len(idx.lengths) > 1 {
		sort.Slice(idx.lengths, func(i, j int) bool { return idx.lengths[i] > idx.lengths[j] })
	}
}

func (idx *ipv4PrefixIndex) lookup(ipU32 uint32) (ruleIdx int, bits int, ok bool) {
	for _, b := range idx.lengths {
		if rIdx, found := idx.tables[b][ipU32&ipv4PrefixMasks[b]]; found {
			return rIdx, int(b), true
		}
	}
	return -1, -1, false
}

// Prepare pre-parses IP/CIDR prefixes and builds O(1)/O(labels) lookup tables
// once when installing a snapshot so the per-flow hot path performs zero string
// parsing allocations and runs in constant time even with thousands of rules.
func (s *PolicySnapshot) Prepare() {
	if s == nil || s.prepared {
		return
	}
	if len(s.ProgramRules) > 0 {
		s.programByPath = make(map[string]int, len(s.ProgramRules))
		s.programByName = make(map[string]int, len(s.ProgramRules))
		for i := range s.ProgramRules {
			r := &s.ProgramRules[i]
			r.matchedLabel = "PROGRAM:" + r.Process
			if p := strings.TrimSpace(r.Path); p != "" {
				key := strings.ToLower(filepath.Clean(p))
				if _, exists := s.programByPath[key]; !exists {
					s.programByPath[key] = i
				}
				continue
			}
			if n := strings.ToLower(strings.TrimSpace(r.Process)); n != "" {
				if _, exists := s.programByName[n]; !exists {
					s.programByName[n] = i
				}
			}
		}
	}

	if len(s.DomainRules) > 0 {
		s.policyDomainIndex = make(map[string]int, len(s.DomainRules))
		for i := range s.DomainRules {
			r := &s.DomainRules[i]
			if r.Kind == "ip" {
				r.matchedLabel = "IP-CIDR," + r.Target
				if !r.hasParsedPrefix {
					if p, ok := parseRulePrefix(r.Target); ok {
						r.parsedPrefix = p
						r.hasParsedPrefix = true
					}
				}
				if r.hasParsedPrefix {
					s.policyIPv4Index.add(r.parsedPrefix, i)
				}
			} else if r.Kind == "domain" {
				r.matchedLabel = "DOMAIN-SUFFIX," + r.Target
				if norm := normalizeDomain(r.Target); norm != "" {
					if _, exists := s.policyDomainIndex[norm]; !exists {
						s.policyDomainIndex[norm] = i
					}
				}
			}
		}
		s.policyIPv4Index.finalize()
	}

	if len(s.RouteRules) > 0 {
		s.routeDomainIndex = make(map[string]int, len(s.RouteRules))
		for i := range s.RouteRules {
			r := &s.RouteRules[i]
			adapterName := r.TargetAdapter.Name
			if !r.TargetAdapter.Valid() {
				adapterName = s.DirectNIC.Name
			}
			if r.Kind == "ip" {
				r.matchedLabel = "ROUTE-IP:" + r.Match
				r.reasonLabel = "命中网段访问规则（" + adapterName + "）"
				if !r.hasParsedPrefix {
					if p, ok := parseRulePrefix(r.Match); ok {
						r.parsedPrefix = p
						r.hasParsedPrefix = true
					}
				}
				if r.hasParsedPrefix {
					s.routeIPv4Index.add(r.parsedPrefix, i)
				}
			} else if r.Kind == "domain" {
				r.matchedLabel = "ROUTE-DOMAIN:" + r.Match
				r.reasonLabel = "命中访问规则（" + adapterName + "）"
				if norm := normalizeDomain(r.Match); norm != "" {
					if _, exists := s.routeDomainIndex[norm]; !exists {
						s.routeDomainIndex[norm] = i
					}
				}
			}
		}
		s.routeIPv4Index.finalize()
	}

	// Auto-populate DirectDNSBypassDomains for hostname-based UpstreamProxyAddr so
	// resolving the proxy server's own hostname never deadlocks via SOCKS5/HTTP.
	if s.UpstreamProxyAddr != "" {
		_, hp := splitUpstreamProxyScheme(s.UpstreamProxyAddr)
		if host, _, err := net.SplitHostPort(hp); err == nil {
			h := normalizeDomain(strings.Trim(host, "[]"))
			if h != "" && strings.Contains(h, ".") {
				if _, ipErr := netip.ParseAddr(h); ipErr != nil {
					if s.DirectDNSBypassDomains == nil {
						s.DirectDNSBypassDomains = map[string]bool{h: true}
					} else if !s.DirectDNSBypassDomains[h] {
						copied := make(map[string]bool, len(s.DirectDNSBypassDomains)+1)
						for k, v := range s.DirectDNSBypassDomains {
							copied[k] = v
						}
						copied[h] = true
						s.DirectDNSBypassDomains = copied
					}
				}
			}
		}
	}

	s.dnsPolicyFingerprint = computeDNSPolicyFingerprint(s)
	s.prepared = true
}

func computeDNSPolicyFingerprint(s *PolicySnapshot) string {
	var b strings.Builder
	b.Grow(256)
	b.WriteString(s.Mode)
	b.WriteByte('|')
	if s.DirectByDefault {
		b.WriteByte('1')
	} else {
		b.WriteByte('0')
	}
	b.WriteByte('|')
	b.WriteString(s.UpstreamProxyAddr)
	b.WriteByte('|')
	b.WriteString(s.DirectNIC.ID)
	b.WriteByte(':')
	b.WriteString(s.DirectNIC.LocalIP.String())
	b.WriteByte(':')
	for _, srv := range s.DirectNIC.DNSServers {
		b.WriteString(srv)
		b.WriteByte(',')
	}
	b.WriteByte('|')
	b.WriteString(s.ProxyUplinkNIC.ID)
	b.WriteByte(':')
	b.WriteString(s.ProxyUplinkNIC.LocalIP.String())
	b.WriteByte('|')
	b.WriteString(s.ProxyTUNAdapter.ID)
	b.WriteByte(':')
	b.WriteString(s.ProxyTUNAdapter.LocalIP.String())
	b.WriteByte('|')
	for _, srv := range s.DirectDNSServers {
		b.WriteString(srv)
		b.WriteByte(',')
	}
	b.WriteByte('|')
	for _, srv := range s.ProxyDNSServers {
		b.WriteString(srv)
		b.WriteByte(',')
	}
	b.WriteByte('|')
	for i := range s.RouteRules {
		if s.RouteRules[i].Kind == "domain" {
			b.WriteString(s.RouteRules[i].Match)
			b.WriteByte('=')
			b.WriteString(s.RouteRules[i].DNS)
			b.WriteByte('>')
			b.WriteString(s.RouteRules[i].TargetAdapter.ID)
			b.WriteByte('@')
			b.WriteString(s.RouteRules[i].TargetAdapter.LocalIP.String())
			b.WriteByte(';')
		}
	}
	b.WriteByte('|')
	for i := range s.DomainRules {
		if s.DomainRules[i].Kind == "domain" {
			b.WriteString(s.DomainRules[i].Target)
			b.WriteByte('=')
			b.WriteString(s.DomainRules[i].Mode)
			b.WriteByte(';')
		}
	}
	return b.String()
}

func parseRulePrefix(raw string) (netip.Prefix, bool) {
	t := strings.TrimSpace(raw)
	if p, err := netip.ParsePrefix(t); err == nil && p.Addr().Is4() {
		return p.Masked(), true
	}
	if a, err := netip.ParseAddr(t); err == nil && a.Unmap().Is4() {
		return netip.PrefixFrom(a.Unmap(), 32), true
	}
	return netip.Prefix{}, false
}

// Config configures the Net Router high-priority transparent gateway.
type Config struct {
	DataRoot    string
	AdapterName string
	TunnelCIDR  string
	TunnelPeer  string
	NRPTDNSIP   string
	MTU         int
	EnableNRPT  bool
	LogFunc     func(msg string)
}

func (c Config) normalized() Config {
	if strings.TrimSpace(c.AdapterName) == "" {
		c.AdapterName = DefaultAdapterName
	}
	if strings.TrimSpace(c.TunnelCIDR) == "" {
		c.TunnelCIDR = DefaultTunnelCIDR
	}
	if strings.TrimSpace(c.TunnelPeer) == "" {
		c.TunnelPeer = DefaultTunnelPeer
	}
	if strings.TrimSpace(c.NRPTDNSIP) == "" {
		c.NRPTDNSIP = DefaultNRPTDNSIP
	}
	if c.MTU < 1280 || c.MTU > 9000 {
		c.MTU = DefaultMTU
	}
	return c
}

type Action string

const (
	ActionDirect Action = "direct"
	ActionProxy  Action = "proxy"
	ActionReject Action = "reject"
)

type FlowRequest struct {
	Proto          string // "tcp" or "udp"
	SrcIP          netip.Addr
	SrcPort        uint16
	DstIP          netip.Addr
	DstPort        uint16
	Domain         string
	ProcessName    string
	ProcessPath    string
	PID            uint32
	IsDynamicProxy bool // dynamically matched listener PID of UpstreamProxyPort
}

type Decision struct {
	Action          Action
	Adapter         AdapterBinding
	UpstreamProxy   string
	ProxyTUNAdapter AdapterBinding
	MatchedRule     string
	Reason          string
}

type Stats struct {
	Running         bool
	AdapterName     string
	TunnelIP        string
	NRPTActive      bool
	UpstreamProxy   string
	ActiveTCP       int64
	ActiveUDP       int64
	TotalDirect     uint64
	TotalVPN        uint64
	TotalProxy      uint64
	TotalDNS        uint64
	TotalBypassLoop uint64
	LastError       string
}
