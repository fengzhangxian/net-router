package netmon

import (
	"sort"
	"strings"
	"time"
)

const (
	DefaultRetentionDays = 7
	MinRetentionDays     = 1
	MaxRetentionDays     = 90
	DefaultMaxLiveEvents = 2000
	DefaultFlushInterval = 5 * time.Second
)

const (
	SourceSNI      = "SNI"
	SourceHTTP     = "HTTP"
	SourceDNSETW   = "DNS"
	SourceDNSCache = "DNS缓存"
	SourceUDP53    = "UDP53"
	SourceHosts    = "Hosts"
)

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

// Event represents one observed outbound network request in the live stream.
type Event struct {
	ID           uint64    `json:"id"`
	Timestamp    time.Time `json:"timestamp"`
	PID          uint32    `json:"pid"`
	Process      string    `json:"process"`
	ProcessPath  string    `json:"processPath,omitempty"`
	Protocol     string    `json:"protocol"`
	DstIP        string    `json:"dstIP"`
	DstPort      uint16    `json:"dstPort"`
	Domain       string    `json:"domain,omitempty"`
	DomainSource string    `json:"domainSource,omitempty"`
}

// AggregatedRecord summarizes repeated requests to the same target by one program.
type AggregatedRecord struct {
	Process      string    `json:"process"`
	ProcessPath  string    `json:"processPath,omitempty"`
	Protocol     string    `json:"protocol"`
	Domain       string    `json:"domain,omitempty"`
	DstIP        string    `json:"dstIP"`
	DstPort      uint16    `json:"dstPort"`
	DomainSource string    `json:"domainSource,omitempty"`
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
	LastSeen      time.Time
	Items         []AggregatedRecord
}

// Filter controls view-level filtering across both live and history snapshots.
type Filter struct {
	Query      string
	Protocol   string // "", "TCP", "UDP"
	DomainOnly bool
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
	if f.Protocol != "" && !strings.EqualFold(proto, f.Protocol) {
		return false
	}
	if f.DomainOnly && strings.TrimSpace(domain) == "" {
		return false
	}
	q := strings.ToLower(strings.TrimSpace(f.Query))
	if q == "" {
		return true
	}
	if strings.Contains(strings.ToLower(process), q) ||
		strings.Contains(strings.ToLower(processPath), q) ||
		strings.Contains(strings.ToLower(domain), q) ||
		strings.Contains(strings.ToLower(dstIP), q) {
		return true
	}
	return false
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

func buildProgramSummaries(records []AggregatedRecord) []ProgramSummary {
	if len(records) == 0 {
		return nil
	}
	type group struct {
		summary ProgramSummary
		domains map[string]struct{}
		ips     map[string]struct{}
	}
	byProc := make(map[string]*group, 16)
	order := make([]string, 0, 16)
	for _, r := range records {
		key := strings.ToLower(r.Process)
		g, ok := byProc[key]
		if !ok {
			g = &group{
				summary: ProgramSummary{
					Process:     r.Process,
					ProcessPath: r.ProcessPath,
					LastSeen:    r.LastSeen,
				},
				domains: make(map[string]struct{}),
				ips:     make(map[string]struct{}),
			}
			byProc[key] = g
			order = append(order, key)
		}
		if g.summary.ProcessPath == "" && r.ProcessPath != "" {
			g.summary.ProcessPath = r.ProcessPath
		}
		g.summary.RequestCount += r.Count
		if r.LastSeen.After(g.summary.LastSeen) {
			g.summary.LastSeen = r.LastSeen
		}
		if r.Domain != "" {
			g.domains[strings.ToLower(r.Domain)] = struct{}{}
		}
		if r.DstIP != "" {
			g.ips[r.DstIP] = struct{}{}
		}
		g.summary.Items = append(g.summary.Items, r)
	}

	out := make([]ProgramSummary, 0, len(order))
	for _, key := range order {
		g := byProc[key]
		g.summary.UniqueDomains = len(g.domains)
		g.summary.UniqueIPs = len(g.ips)
		sort.Slice(g.summary.Items, func(i, j int) bool {
			a, b := g.summary.Items[i], g.summary.Items[j]
			if !a.LastSeen.Equal(b.LastSeen) {
				return a.LastSeen.After(b.LastSeen)
			}
			if a.Count != b.Count {
				return a.Count > b.Count
			}
			if a.Domain != b.Domain {
				return a.Domain < b.Domain
			}
			return a.DstIP < b.DstIP
		})
		out = append(out, g.summary)
	}

	sort.Slice(out, func(i, j int) bool {
		if !out[i].LastSeen.Equal(out[j].LastSeen) {
			return out[i].LastSeen.After(out[j].LastSeen)
		}
		if out[i].RequestCount != out[j].RequestCount {
			return out[i].RequestCount > out[j].RequestCount
		}
		return strings.ToLower(out[i].Process) < strings.ToLower(out[j].Process)
	})
	return out
}
