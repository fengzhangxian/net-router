package netmon

import (
	"net/netip"
	"slices"
	"strings"
	"time"
)

const (
	DefaultRetentionDays = 7
	MinRetentionDays     = 1
	MaxRetentionDays     = 90
	DefaultMaxLiveEvents = 2000
	DefaultFlushInterval = 30 * time.Second
)

const (
	SourceSNI      = "SNI"
	SourceHTTP     = "HTTP"
	SourceDNSETW   = "DNS"
	SourceDNSCache = "DNS缓存"
	SourceUDP53    = "UDP53"
	SourceHosts    = "Hosts"
)

const (
	protoTCP uint8 = 6
	protoUDP uint8 = 17
)

func protoToCode(proto string) uint8 {
	if proto == "UDP" {
		return protoUDP
	}
	return protoTCP
}

// Config controls the standalone local network request monitor.
// It has zero dependency on any proxy client or proxy kernel.
type Config struct {
	DataDir         string
	RetentionDays   int
	MaxLiveEvents   int
	EnablePacketSNI bool
	FlushInterval   time.Duration
}

func (c Config) normalized() Config {
	if c.RetentionDays < MinRetentionDays {
		c.RetentionDays = DefaultRetentionDays
	} else if c.RetentionDays > MaxRetentionDays {
		c.RetentionDays = MaxRetentionDays
	}
	if c.MaxLiveEvents <= 0 {
		c.MaxLiveEvents = DefaultMaxLiveEvents
	}
	if c.FlushInterval <= 0 {
		c.FlushInterval = DefaultFlushInterval
	}
	return c
}

// RouteInfo describes the resolved routing path for an observed network request.
type RouteInfo struct {
	Path   string // Concise path for table display, e.g. "代理 → WLAN" or "直连 → 以太网"
	Kind   string // Semantic route category: "proxy", "direct", "vpn", "reject", ""
	Detail string // Full hop chain, matched rule, and reason for hover tooltips
}

// RouteQuery carries flow metadata needed to resolve how a request is routed.
type RouteQuery struct {
	PID         uint32
	Process     string
	ProcessPath string
	Protocol    string
	SrcIP       netip.Addr
	SrcPort     uint16
	DstIP       netip.Addr
	DstPort     uint16
	Domain      string
}

// RouteResolver resolves the routing path for an observed flow.
// Implementations must be fast, lock-free/non-blocking, and must not call back into Monitor.
type RouteResolver func(RouteQuery) RouteInfo

// Event represents one observed outbound network request in the live stream.
type Event struct {
	ID           uint64    `json:"id"`
	Timestamp    time.Time `json:"timestamp"`
	PID          uint32    `json:"pid"`
	Process      string    `json:"process"`
	ProcessPath  string    `json:"processPath,omitempty"`
	Protocol     string    `json:"protocol"`
	SrcIP        string    `json:"srcIP,omitempty"`
	DstIP        string    `json:"dstIP"`
	DstPort      uint16    `json:"dstPort"`
	Domain       string    `json:"domain,omitempty"`
	DomainSource string    `json:"domainSource,omitempty"`
	RoutePath    string    `json:"routePath,omitempty"`
	RouteKind    string    `json:"routeKind,omitempty"`
	RouteDetail  string    `json:"routeDetail,omitempty"`
	SpeedUpBPS   float64   `json:"speedUpBPS,omitempty"`
	SpeedDownBPS float64   `json:"speedDownBPS,omitempty"`
	BytesUp      uint64    `json:"bytesUp,omitempty"`
	BytesDown    uint64    `json:"bytesDown,omitempty"`
}

// AggregatedRecord summarizes repeated requests to the same target by one program.
type AggregatedRecord struct {
	Process      string    `json:"process"`
	ProcessPath  string    `json:"processPath,omitempty"`
	Protocol     string    `json:"protocol"`
	Domain       string    `json:"domain,omitempty"`
	SrcIP        string    `json:"srcIP,omitempty"`
	DstIP        string    `json:"dstIP"`
	DstPort      uint16    `json:"dstPort"`
	DomainSource string    `json:"domainSource,omitempty"`
	RoutePath    string    `json:"routePath,omitempty"`
	RouteKind    string    `json:"routeKind,omitempty"`
	RouteDetail  string    `json:"routeDetail,omitempty"`
	SpeedUpBPS   float64   `json:"-"`
	SpeedDownBPS float64   `json:"-"`
	BytesUp      uint64    `json:"bytesUp,omitempty"`
	BytesDown    uint64    `json:"bytesDown,omitempty"`
	Count        int64     `json:"count"`
	FirstSeen    time.Time `json:"firstSeen"`
	LastSeen     time.Time `json:"lastSeen"`
}

// ProgramSummary groups aggregated records under one program for the master-detail view.
type ProgramSummary struct {
	Process       string
	ProcessPath   string
	RequestCount  int64
	UniqueDomains int
	UniqueIPs     int
	SpeedUpBPS    float64
	SpeedDownBPS  float64
	BytesUp       uint64
	BytesDown     uint64
	LastSeen      time.Time
	Items         []AggregatedRecord
}

// Filter controls view-level filtering across both live and history snapshots.
type Filter struct {
	Query      string
	Protocol   string // "", "TCP", "UDP"
	DomainOnly bool
}

type compiledFilter struct {
	queryLower   string
	queryHasPort bool
	proto        string
	domainOnly   bool
	asciiQuery   bool
}

func compileFilter(f Filter) compiledFilter {
	q := strings.ToLower(strings.TrimSpace(f.Query))
	hasPort := false
	ascii := true
	for i := 0; i < len(q); i++ {
		c := q[i]
		if c >= 0x80 {
			ascii = false
		}
		if (c >= '0' && c <= '9') || c == ':' {
			hasPort = true
		}
	}
	return compiledFilter{
		queryLower:   q,
		queryHasPort: hasPort,
		proto:        strings.ToUpper(strings.TrimSpace(f.Protocol)),
		domainOnly:   f.DomainOnly,
		asciiQuery:   ascii,
	}
}

func (cf compiledFilter) matches(process, processPath, proto, domain, dstIP, routePath string, dstPort uint16) bool {
	if cf.proto != "" && !strings.EqualFold(proto, cf.proto) {
		return false
	}
	if cf.domainOnly && domain == "" {
		return false
	}
	if cf.queryLower == "" {
		return true
	}
	if cf.asciiQuery {
		if containsLowerASCII(process, cf.queryLower) ||
			containsLowerASCII(domain, cf.queryLower) ||
			containsLowerASCII(dstIP, cf.queryLower) ||
			containsLowerASCII(routePath, cf.queryLower) ||
			containsLowerASCII(processPath, cf.queryLower) {
			return true
		}
		if cf.queryHasPort && dstPort > 0 {
			var buf [64]byte
			n := copy(buf[:], dstIP)
			if n < len(buf)-6 {
				buf[n] = ':'
				n += 1 + appendUint16(buf[n+1:], dstPort)
				if containsLowerASCIIBytes(buf[:n], cf.queryLower) {
					return true
				}
			}
		}
		return false
	}
	if strings.Contains(strings.ToLower(process), cf.queryLower) ||
		strings.Contains(strings.ToLower(processPath), cf.queryLower) ||
		strings.Contains(strings.ToLower(domain), cf.queryLower) ||
		strings.Contains(strings.ToLower(dstIP), cf.queryLower) ||
		strings.Contains(strings.ToLower(routePath), cf.queryLower) {
		return true
	}
	return false
}

// containsLowerASCII checks whether s contains lowerNeedle (already ASCII-lowercased)
// with zero heap allocations.
func containsLowerASCII(s, lowerNeedle string) bool {
	nl := len(lowerNeedle)
	sl := len(s)
	if nl == 0 {
		return true
	}
	if nl > sl {
		return false
	}
	first := lowerNeedle[0]
	limit := sl - nl
	for i := 0; i <= limit; i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != first {
			continue
		}
		matched := true
		for j := 1; j < nl; j++ {
			b := s[i+j]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if b != lowerNeedle[j] {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

func containsLowerASCIIBytes(s []byte, lowerNeedle string) bool {
	nl := len(lowerNeedle)
	sl := len(s)
	if nl == 0 {
		return true
	}
	if nl > sl {
		return false
	}
	first := lowerNeedle[0]
	limit := sl - nl
	for i := 0; i <= limit; i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != first {
			continue
		}
		matched := true
		for j := 1; j < nl; j++ {
			b := s[i+j]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if b != lowerNeedle[j] {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

func appendUint16(dst []byte, v uint16) int {
	if v == 0 {
		dst[0] = '0'
		return 1
	}
	var tmp [5]byte
	i := len(tmp)
	for v > 0 {
		i--
		tmp[i] = byte('0' + v%10)
		v /= 10
	}
	return copy(dst, tmp[i:])
}

// Status describes the current runtime state and counters of the monitor.
type Status struct {
	Supported       bool
	Running         bool
	SNIEnabled      bool
	StartedAt       time.Time
	Error           string
	KernelNetEvents uint64
	DNSEvents       uint64
	PacketEvents    uint64
	SNIHits         uint64
	LiveEventCount  int
	LiveUniqueCount int
	PreloadedDNS    int
}

// LiveSnapshot is a consistent point-in-time view of in-memory monitoring data.
type LiveSnapshot struct {
	Revision uint64
	Status   Status
	Events   []Event
	Records  []AggregatedRecord
	Programs []ProgramSummary
}

// HistorySnapshot is a point-in-time view of persisted historical records.
type HistorySnapshot struct {
	Days     int
	Dates    []string
	Records  []AggregatedRecord
	Programs []ProgramSummary
}

func matchesFilter(process, processPath, proto, domain, dstIP string, dstPort uint16, f Filter) bool {
	return compileFilter(f).matches(process, processPath, proto, domain, dstIP, "", dstPort)
}

// consolidateEmptyDomainRecords merges a domainless ("仅 IP") row into a named
// domain row in place when the same (process, protocol, dstIP, dstPort) tuple
// has exactly one unambiguous domain. Multi-domain shared CDN IPs stay separate.
func consolidateEmptyDomainRecords(records []AggregatedRecord) []AggregatedRecord {
	if len(records) <= 1 {
		return records
	}
	type targetKey struct {
		proc  string
		proto string
		ip    string
		port  uint16
	}
	// namedIdx maps targetKey -> index of sole named record, or -1 if ambiguous (2+ domains).
	namedIdx := make(map[targetKey]int, len(records))
	hasEmpty := false
	for i := range records {
		r := &records[i]
		if r.Domain == "" {
			hasEmpty = true
			continue
		}
		k := targetKey{
			proc:  strings.ToLower(r.Process),
			proto: r.Protocol,
			ip:    r.DstIP,
			port:  r.DstPort,
		}
		if _, exists := namedIdx[k]; exists {
			namedIdx[k] = -1
		} else {
			namedIdx[k] = i
		}
	}
	if !hasEmpty || len(namedIdx) == 0 {
		return records
	}

	for i := range records {
		r := &records[i]
		if r.Domain != "" {
			continue
		}
		k := targetKey{
			proc:  strings.ToLower(r.Process),
			proto: r.Protocol,
			ip:    r.DstIP,
			port:  r.DstPort,
		}
		if dstIdx, ok := namedIdx[k]; ok && dstIdx >= 0 {
			dst := &records[dstIdx]
			dst.Count += r.Count
			dst.BytesUp += r.BytesUp
			dst.BytesDown += r.BytesDown
			dst.SpeedUpBPS += r.SpeedUpBPS
			dst.SpeedDownBPS += r.SpeedDownBPS
			if dst.ProcessPath == "" && r.ProcessPath != "" {
				dst.ProcessPath = r.ProcessPath
			}
			if r.RoutePath != "" && (dst.RoutePath == "" || r.LastSeen.After(dst.LastSeen)) {
				dst.RoutePath = r.RoutePath
				dst.RouteKind = r.RouteKind
				dst.RouteDetail = r.RouteDetail
				if r.SrcIP != "" {
					dst.SrcIP = r.SrcIP
				}
			} else if dst.SrcIP == "" && r.SrcIP != "" {
				dst.SrcIP = r.SrcIP
			}
			if !r.FirstSeen.IsZero() && (dst.FirstSeen.IsZero() || r.FirstSeen.Before(dst.FirstSeen)) {
				dst.FirstSeen = r.FirstSeen
			}
			if r.LastSeen.After(dst.LastSeen) {
				dst.LastSeen = r.LastSeen
			}
			r.Count = -1 // mark merged for compaction
		}
	}

	writeIdx := 0
	for i := range records {
		if records[i].Count < 0 {
			continue
		}
		if writeIdx != i {
			records[writeIdx] = records[i]
		}
		writeIdx++
	}
	return records[:writeIdx]
}

// sourcePriority ranks domain evidence so direct per-connection SNI/HTTP beats
// IP-based DNS heuristics (preventing shared-CDN domain mixups).
func sourcePriority(src string) int {
	switch src {
	case SourceSNI:
		return 60
	case SourceHTTP:
		return 55
	case SourceDNSETW:
		return 40
	case SourceUDP53:
		return 30
	case SourceDNSCache:
		return 20
	case SourceHosts:
		return 10
	default:
		return 0
	}
}

func compareAggRecords(a, b AggregatedRecord) int {
	if !a.LastSeen.Equal(b.LastSeen) {
		if a.LastSeen.After(b.LastSeen) {
			return -1
		}
		return 1
	}
	if a.Count != b.Count {
		if a.Count > b.Count {
			return -1
		}
		return 1
	}
	if a.Domain != b.Domain {
		return strings.Compare(a.Domain, b.Domain)
	}
	if a.DstIP != b.DstIP {
		return strings.Compare(a.DstIP, b.DstIP)
	}
	return strings.Compare(a.Process, b.Process)
}

func buildProgramSummaries(records []AggregatedRecord) []ProgramSummary {
	if len(records) == 0 {
		return nil
	}
	type group struct {
		procLower string
		summary   ProgramSummary
		domains   map[string]struct{}
		ips       map[string]struct{}
	}
	byProc := make(map[string]*group, 24)
	groups := make([]*group, 0, 24)
	for _, r := range records {
		key := strings.ToLower(r.Process)
		g, ok := byProc[key]
		if !ok {
			g = &group{
				procLower: key,
				summary: ProgramSummary{
					Process:     r.Process,
					ProcessPath: r.ProcessPath,
					LastSeen:    r.LastSeen,
				},
				domains: make(map[string]struct{}, 4),
				ips:     make(map[string]struct{}, 4),
			}
			byProc[key] = g
			groups = append(groups, g)
		}
		if g.summary.ProcessPath == "" && r.ProcessPath != "" {
			g.summary.ProcessPath = r.ProcessPath
		}
		g.summary.RequestCount += r.Count
		g.summary.SpeedUpBPS += r.SpeedUpBPS
		g.summary.SpeedDownBPS += r.SpeedDownBPS
		g.summary.BytesUp += r.BytesUp
		g.summary.BytesDown += r.BytesDown
		if r.LastSeen.After(g.summary.LastSeen) {
			g.summary.LastSeen = r.LastSeen
		}
		if r.Domain != "" {
			g.domains[r.Domain] = struct{}{}
		}
		if r.DstIP != "" {
			g.ips[r.DstIP] = struct{}{}
		}
		g.summary.Items = append(g.summary.Items, r)
	}

	slices.SortFunc(groups, func(a, b *group) int {
		if !a.summary.LastSeen.Equal(b.summary.LastSeen) {
			if a.summary.LastSeen.After(b.summary.LastSeen) {
				return -1
			}
			return 1
		}
		if a.summary.RequestCount != b.summary.RequestCount {
			if a.summary.RequestCount > b.summary.RequestCount {
				return -1
			}
			return 1
		}
		return strings.Compare(a.procLower, b.procLower)
	})

	out := make([]ProgramSummary, len(groups))
	for i, g := range groups {
		g.summary.UniqueDomains = len(g.domains)
		g.summary.UniqueIPs = len(g.ips)
		slices.SortFunc(g.summary.Items, compareAggRecords)
		out[i] = g.summary
	}
	return out
}
