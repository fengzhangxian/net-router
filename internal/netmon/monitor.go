package netmon

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	dnsCacheTTL     = 10 * time.Minute
	flowStateTTL    = 5 * time.Minute
	udpDedupWindow  = 5 * time.Second
	pidNegCacheTTL  = 30 * time.Second
	maxTrackedFlows = 16384
	maxTrackedDNS   = 16384
	maxTrackedPIDs  = 8192
	maxLiveAgg      = 10000
	maxIPStrCache   = 4096
)

type flowKey struct {
	Proto uint8
	SrcIP netip.Addr
	SrcPt uint16
	DstIP netip.Addr
	DstPt uint16
}

type procInfo struct {
	Name         string
	Path         string
	UpdatedAt    time.Time
	NeedFullPath bool
	Failed       bool
}

type procSeed struct {
	PID  uint32
	Name string
}

type dnsEntry struct {
	Domain string
	Source string
	At     time.Time
}

type pidIPKey struct {
	PID uint32
	IP  netip.Addr
}

type flowBinding struct {
	Key          flowKey
	DstAddr      netip.Addr
	PID          uint32
	Process      string
	ProcessPath  string
	Proto        string
	DstIP        string
	DstPort      uint16
	Domain       string
	DomainSource string
	EventID      uint64
	AggKey       string
	DateKey      string
	CreatedAt    time.Time
	LastSeen     time.Time
}

type flowHostHint struct {
	Domain string
	Source string
	At     time.Time
}

type captureBackend interface {
	Start(m *Monitor, enableSNI bool) error
	Stop()
	SetSNIEnabled(enabled bool) error
	QueryProcess(pid uint32) (name, fullPath string)
	PreloadSystemState(m *Monitor) (dnsCount int)
	Supported() bool
}

type asyncDNSPreloader interface {
	PreloadDNSCacheAsync(ctx context.Context, m *Monitor) int
}

// Monitor observes local process network requests (domains and IPs) using native
// OS telemetry, completely independent of any proxy software.
type Monitor struct {
	cfg     Config
	store   *HistoryStore
	backend captureBackend

	lifecycleMu sync.Mutex
	stateMu     sync.Mutex
	running     bool
	sniOn     bool
	startedAt time.Time
	lastErr   string
	stopCh    chan struct{}
	bgCancel  context.CancelFunc
	bgWg      sync.WaitGroup

	// pidMu protects pidInfo independently of mu so OpenProcess syscalls never
	// stall ETW packet/connection ingestion or UI snapshots.
	pidMu   sync.RWMutex
	pidInfo map[uint32]procInfo

	mu             sync.RWMutex
	nextEventID    uint64
	pidDNS         map[pidIPKey]dnsEntry
	globalDNS      map[netip.Addr]dnsEntry
	hostsDNS       map[netip.Addr]string
	flowBind       map[flowKey]*flowBinding
	domainlessByIP map[netip.Addr]map[flowKey]*flowBinding
	flowHost       map[flowKey]flowHostHint
	ipStrCache     map[netip.Addr]string

	// Cached date formatting for YYYY-MM-DD (avoids time.Format allocs on hot path).
	dateYear  int
	dateMonth time.Month
	dateDay   int
	dateStr   string

	// O(1) circular ring buffer for live events.
	ring       []Event
	ringCap    int
	ringHead   int
	ringCount  int
	ringBaseID uint64

	liveAgg    map[string]*AggregatedRecord
	dirtyDaily map[string]map[string]*AggregatedRecord

	// Revision-keyed LiveSnapshot cache so 60fps UI frames & repeated queries
	// with unchanged state return in ~100ns with zero heap allocations.
	snapCacheMu    sync.Mutex
	lastSnapValid  bool
	lastSnapRev    uint64
	lastSnapFilter Filter
	lastSnap       LiveSnapshot

	rev             atomic.Uint64
	liveEventCount  atomic.Int32
	liveUniqueCount atomic.Int32
	preloadedDNS    atomic.Int32
	evKernelNet     atomic.Uint64
	evDNSClient     atomic.Uint64
	evPacket        atomic.Uint64
	sniHits         atomic.Uint64
}

// New creates a Monitor backed by the current platform's native capture backend.
func New(cfg Config) *Monitor {
	return newWithBackend(cfg, newPlatformBackend())
}

func newWithBackend(cfg Config, backend captureBackend) *Monitor {
	cfg = cfg.normalized()
	m := &Monitor{
		cfg:            cfg,
		store:          NewHistoryStore(cfg.DataDir),
		backend:        backend,
		sniOn:          cfg.EnablePacketSNI,
		pidInfo:        make(map[uint32]procInfo, 256),
		pidDNS:         make(map[pidIPKey]dnsEntry, 256),
		globalDNS:      make(map[netip.Addr]dnsEntry, 256),
		hostsDNS:       make(map[netip.Addr]string, 64),
		flowBind:       make(map[flowKey]*flowBinding, 512),
		domainlessByIP: make(map[netip.Addr]map[flowKey]*flowBinding, 128),
		flowHost:       make(map[flowKey]flowHostHint, 256),
		ipStrCache:     make(map[netip.Addr]string, 256),
		ringCap:        cfg.MaxLiveEvents,
		liveAgg:        make(map[string]*AggregatedRecord, 256),
		dirtyDaily:     make(map[string]map[string]*AggregatedRecord, 2),
	}
	m.rev.Store(1)
	return m
}

func (m *Monitor) Supported() bool {
	return m != nil && m.backend != nil && m.backend.Supported()
}

// Revision returns a monotonically increasing counter bumped whenever observable
// live data or monitor state changes. Callers can compare Revision() cheaply
// to skip redundant snapshots and UI redraws.
func (m *Monitor) Revision() uint64 {
	if m == nil {
		return 0
	}
	return m.rev.Load()
}

// Start begins capturing local process network activity and periodic history persistence.
func (m *Monitor) Start() error {
	if m == nil {
		return nil
	}
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()

	m.stateMu.Lock()
	defer m.stateMu.Unlock()

	if m.running {
		return nil
	}
	if m.backend == nil || !m.backend.Supported() {
		m.lastErr = "当前系统不支持本地网络请求监控（仅支持 Windows）"
		m.rev.Add(1)
		return fmt.Errorf("%s", m.lastErr)
	}

	m.preloadedDNS.Store(0)
	if count := m.backend.PreloadSystemState(m); count > 0 {
		m.preloadedDNS.Store(int32(count))
	}

	if err := m.backend.Start(m, m.sniOn); err != nil {
		m.lastErr = err.Error()
		m.rev.Add(1)
		return err
	}

	bgCtx, bgCancel := context.WithCancel(context.Background())
	m.running = true
	m.startedAt = time.Now()
	m.lastErr = ""
	m.stopCh = make(chan struct{})
	m.bgCancel = bgCancel
	m.rev.Add(1)

	stopCh := m.stopCh
	m.bgWg.Add(1)
	go func() {
		defer m.bgWg.Done()
		_ = m.store.Prune(time.Now(), m.RetentionDays())
		m.backgroundLoop(stopCh)
	}()

	if asyncPreloader, ok := m.backend.(asyncDNSPreloader); ok {
		m.bgWg.Add(1)
		go func() {
			defer m.bgWg.Done()
			if n := asyncPreloader.PreloadDNSCacheAsync(bgCtx, m); n > 0 && bgCtx.Err() == nil {
				m.preloadedDNS.Add(int32(n))
			}
		}()
	}
	return nil
}

// Stop halts live capture cleanly and flushes all pending history records to disk.
func (m *Monitor) Stop() {
	if m == nil {
		return
	}
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()

	m.stateMu.Lock()
	if !m.running {
		m.stateMu.Unlock()
		_ = m.Flush()
		return
	}
	m.running = false
	stopCh := m.stopCh
	m.stopCh = nil
	bgCancel := m.bgCancel
	m.bgCancel = nil
	m.stateMu.Unlock()
	m.rev.Add(1)

	if bgCancel != nil {
		bgCancel()
	}
	if stopCh != nil {
		close(stopCh)
	}
	if m.backend != nil {
		m.backend.Stop()
	}
	m.bgWg.Wait()
	_ = m.Flush()
}

// SetSNIEnabled toggles passive NDIS packet inspection (SNI/HTTP/UDP53).
func (m *Monitor) SetSNIEnabled(enabled bool) error {
	if m == nil {
		return nil
	}
	m.stateMu.Lock()
	defer m.stateMu.Unlock()
	if m.sniOn == enabled {
		return nil
	}
	m.sniOn = enabled
	m.cfg.EnablePacketSNI = enabled
	if m.running && m.backend != nil {
		if err := m.backend.SetSNIEnabled(enabled); err != nil {
			m.lastErr = err.Error()
			m.rev.Add(1)
			return err
		}
	}
	m.rev.Add(1)
	return nil
}

// SetRetentionDays updates how many days of daily history are kept and prunes immediately.
func (m *Monitor) SetRetentionDays(days int) {
	if m == nil {
		return
	}
	if days < MinRetentionDays {
		days = DefaultRetentionDays
	} else if days > MaxRetentionDays {
		days = MaxRetentionDays
	}
	m.stateMu.Lock()
	m.cfg.RetentionDays = days
	m.stateMu.Unlock()
	_ = m.store.Prune(time.Now(), days)
}

func (m *Monitor) RetentionDays() int {
	if m == nil {
		return DefaultRetentionDays
	}
	m.stateMu.Lock()
	defer m.stateMu.Unlock()
	return m.cfg.RetentionDays
}

func (m *Monitor) backgroundLoop(stopCh <-chan struct{}) {
	flushTicker := time.NewTicker(m.cfg.FlushInterval)
	gcTicker := time.NewTicker(time.Minute)
	defer flushTicker.Stop()
	defer gcTicker.Stop()

	lastPruneDay := time.Now().Format(dateLayout)
	for {
		select {
		case <-stopCh:
			return
		case <-flushTicker.C:
			_ = m.Flush()
		case now := <-gcTicker.C:
			m.gcCaches(now)
			day := now.Format(dateLayout)
			if day != lastPruneDay {
				lastPruneDay = day
				_ = m.store.Prune(now, m.RetentionDays())
			}
		}
	}
}

// Flush persists all pending aggregated deltas into daily JSON files.
func (m *Monitor) Flush() error {
	if m == nil || m.store == nil {
		return nil
	}
	m.mu.Lock()
	if len(m.dirtyDaily) == 0 {
		m.mu.Unlock()
		return nil
	}
	pending := m.dirtyDaily
	m.dirtyDaily = make(map[string]map[string]*AggregatedRecord, 2)
	m.mu.Unlock()

	var firstErr error
	for date, bucket := range pending {
		list := make([]AggregatedRecord, 0, len(bucket))
		for _, r := range bucket {
			list = append(list, *r)
		}
		if err := m.store.MergeDay(date, list); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// ClearLive clears in-memory live records and aggregations without deleting persisted history.
func (m *Monitor) ClearLive() {
	if m == nil {
		return
	}
	_ = m.Flush()
	m.mu.Lock()
	m.ringHead = 0
	m.ringCount = 0
	m.ringBaseID = 0
	m.liveAgg = make(map[string]*AggregatedRecord, 128)
	m.flowBind = make(map[flowKey]*flowBinding, 256)
	m.domainlessByIP = make(map[netip.Addr]map[flowKey]*flowBinding, 64)
	m.liveEventCount.Store(0)
	m.liveUniqueCount.Store(0)
	m.rev.Add(1)
	m.mu.Unlock()
}

// ClearHistory deletes all persisted daily history files and pending unsaved deltas.
func (m *Monitor) ClearHistory() error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	m.dirtyDaily = make(map[string]map[string]*AggregatedRecord, 2)
	m.mu.Unlock()
	if m.store == nil {
		return nil
	}
	return m.store.Clear()
}

// Status returns a snapshot of monitor health and counters.
func (m *Monitor) Status() Status {
	if m == nil {
		return Status{}
	}
	m.stateMu.Lock()
	st := Status{
		Supported:  m.backend != nil && m.backend.Supported(),
		Running:    m.running,
		SNIEnabled: m.sniOn,
		StartedAt:  m.startedAt,
		Error:      m.lastErr,
	}
	m.stateMu.Unlock()

	st.LiveEventCount = int(m.liveEventCount.Load())
	st.LiveUniqueCount = int(m.liveUniqueCount.Load())
	st.KernelNetEvents = m.evKernelNet.Load()
	st.DNSEvents = m.evDNSClient.Load()
	st.PacketEvents = m.evPacket.Load()
	st.SNIHits = m.sniHits.Load()
	st.PreloadedDNS = int(m.preloadedDNS.Load())
	return st
}

// LiveSnapshot returns filtered live events (newest first), deduplicated records,
// and per-program summaries. Steady-state calls with unchanged revision and
// filter hit the O(1) snapshot cache with zero heap allocations.
func (m *Monitor) LiveSnapshot(filter Filter) LiveSnapshot {
	if m == nil {
		return LiveSnapshot{}
	}
	rev := m.rev.Load()
	m.snapCacheMu.Lock()
	if m.lastSnapValid && m.lastSnapRev == rev && m.lastSnapFilter == filter {
		snap := m.lastSnap
		m.snapCacheMu.Unlock()
		snap.Status = m.Status()
		return snap
	}
	m.snapCacheMu.Unlock()

	cf := compileFilter(filter)
	snap := LiveSnapshot{
		Status: m.Status(),
	}

	m.mu.RLock()
	rev = m.rev.Load()
	events := make([]Event, 0, min(m.ringCount, 256))
	for k := m.ringCount - 1; k >= 0; k-- {
		idx := m.ringHead + k
		if idx >= m.ringCap {
			idx -= m.ringCap
		}
		e := m.ring[idx]
		if cf.matches(e.Process, e.ProcessPath, e.Protocol, e.Domain, e.DstIP, e.DstPort) {
			events = append(events, e)
		}
	}
	records := make([]AggregatedRecord, 0, len(m.liveAgg))
	for _, r := range m.liveAgg {
		records = append(records, *r)
	}
	m.mu.RUnlock()

	records = consolidateEmptyDomainRecords(records)
	if cf.queryLower != "" || cf.proto != "" || cf.domainOnly {
		writeIdx := 0
		for i := range records {
			r := &records[i]
			if cf.matches(r.Process, r.ProcessPath, r.Protocol, r.Domain, r.DstIP, r.DstPort) {
				if writeIdx != i {
					records[writeIdx] = records[i]
				}
				writeIdx++
			}
		}
		records = records[:writeIdx]
	}

	slices.SortFunc(records, compareAggRecords)
	snap.Revision = rev
	snap.Events = events
	snap.Records = records
	snap.Programs = buildProgramSummaries(records)

	m.snapCacheMu.Lock()
	if !m.lastSnapValid || rev >= m.lastSnapRev {
		m.lastSnapValid = true
		m.lastSnapRev = rev
		m.lastSnapFilter = filter
		m.lastSnap = snap
	}
	m.snapCacheMu.Unlock()
	return snap
}

// HistorySnapshot flushes pending records first so today's history is up to date,
// then returns filtered historical records for the requested day window.
func (m *Monitor) HistorySnapshot(days int, filter Filter) (HistorySnapshot, error) {
	if m == nil || m.store == nil {
		return HistorySnapshot{Days: days}, nil
	}
	_ = m.Flush()
	return m.store.Load(time.Now(), days, filter)
}

// ObserveProcess records a process start / snapshot entry so even short-lived
// processes keep their name and executable path.
func (m *Monitor) ObserveProcess(pid uint32, name, fullPath string, at time.Time) {
	if m == nil || pid == 0 {
		return
	}
	name = strings.TrimSpace(name)
	fullPath = strings.TrimSpace(fullPath)
	if name == "" && fullPath != "" {
		name = filepath.Base(fullPath)
	}
	if name == "" {
		return
	}
	if at.IsZero() {
		at = time.Now()
	}
	m.pidMu.Lock()
	m.pidInfo[pid] = procInfo{Name: name, Path: fullPath, UpdatedAt: at}
	m.pidMu.Unlock()
}

// observeProcessesBatch seeds process names from a Toolhelp32 snapshot in one
// lock acquisition. Full paths are resolved lazily off-lock only if a PID
// actually sends network traffic.
func (m *Monitor) observeProcessesBatch(entries []procSeed, at time.Time) {
	if m == nil || len(entries) == 0 {
		return
	}
	if at.IsZero() {
		at = time.Now()
	}
	m.pidMu.Lock()
	for _, e := range entries {
		if e.PID == 0 || e.Name == "" {
			continue
		}
		if cur, ok := m.pidInfo[e.PID]; ok && cur.Path != "" {
			continue
		}
		m.pidInfo[e.PID] = procInfo{
			Name:         e.Name,
			UpdatedAt:    at,
			NeedFullPath: true,
		}
	}
	m.pidMu.Unlock()
}

// ObserveHosts preloads static IP -> domain entries from the OS hosts file.
func (m *Monitor) ObserveHosts(entries map[netip.Addr]string) {
	if m == nil || len(entries) == 0 {
		return
	}
	m.mu.Lock()
	for ip, dom := range entries {
		if ip.IsValid() && dom != "" {
			m.hostsDNS[ip.Unmap()] = dom
		}
	}
	m.mu.Unlock()
}

// ObserveDNS records a DNS resolution (from DNS-Client ETW, preloaded Windows
// DNS cache, or passive UDP/53 response inspection).
func (m *Monitor) ObserveDNS(pid uint32, domain string, ips []netip.Addr, source string, at time.Time) {
	if m == nil {
		return
	}
	dom := normalizeDomain(domain)
	if dom == "" || len(ips) == 0 {
		return
	}
	if at.IsZero() {
		at = time.Now()
	}
	srcPrio := sourcePriority(source)

	m.mu.Lock()
	defer m.mu.Unlock()

	upgraded := false
	for _, ip := range ips {
		ip = ip.Unmap()
		if !ip.IsValid() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
			continue
		}
		if pid > 0 {
			k := pidIPKey{PID: pid, IP: ip}
			if cur, ok := m.pidDNS[k]; !ok || srcPrio >= sourcePriority(cur.Source) || at.Sub(cur.At) > 2*time.Second {
				m.pidDNS[k] = dnsEntry{Domain: dom, Source: source, At: at}
			}
		}
		if cur, ok := m.globalDNS[ip]; !ok || srcPrio >= sourcePriority(cur.Source) || at.Sub(cur.At) > 2*time.Second {
			m.globalDNS[ip] = dnsEntry{Domain: dom, Source: source, At: at}
		}
		// O(1) backfill of recent domainless flows for this IP.
		if bucket := m.domainlessByIP[ip]; len(bucket) > 0 {
			for _, fb := range bucket {
				if at.Sub(fb.LastSeen) <= 30*time.Second && (pid == 0 || fb.PID == pid) {
					m.upgradeFlowDomainLocked(fb, dom, source, at)
					upgraded = true
				}
			}
		}
	}
	if upgraded {
		m.rev.Add(1)
	}
}

func (m *Monitor) resolveProcess(pid uint32, now time.Time) (string, string) {
	if pid == 0 || pid == 4 {
		return "System", ""
	}
	m.pidMu.RLock()
	info, ok := m.pidInfo[pid]
	m.pidMu.RUnlock()

	if ok {
		if info.Failed {
			if now.Sub(info.UpdatedAt) <= pidNegCacheTTL {
				if info.Name != "" {
					return info.Name, ""
				}
				return "PID:" + strconv.FormatUint(uint64(pid), 10), ""
			}
		} else if info.Name != "" && !info.NeedFullPath {
			return info.Name, info.Path
		}
	}

	if m.backend != nil {
		name, path := m.backend.QueryProcess(pid)
		if name != "" {
			m.pidMu.Lock()
			m.pidInfo[pid] = procInfo{Name: name, Path: path, UpdatedAt: now}
			m.pidMu.Unlock()
			return name, path
		}
	}

	// Negative-cache failed lookup so dead/protected PIDs don't hammer OpenProcess.
	fallbackName := info.Name
	if fallbackName == "" {
		fallbackName = "PID:" + strconv.FormatUint(uint64(pid), 10)
	}
	m.pidMu.Lock()
	m.pidInfo[pid] = procInfo{Name: fallbackName, UpdatedAt: now, Failed: true}
	m.pidMu.Unlock()
	return fallbackName, ""
}

func (m *Monitor) lookupDNSLocked(pid uint32, ip netip.Addr, now time.Time) (string, string) {
	if pid > 0 {
		if e, ok := m.pidDNS[pidIPKey{PID: pid, IP: ip}]; ok && now.Sub(e.At) <= dnsCacheTTL {
			return e.Domain, e.Source
		}
	}
	if e, ok := m.globalDNS[ip]; ok && now.Sub(e.At) <= dnsCacheTTL {
		return e.Domain, e.Source
	}
	if dom, ok := m.hostsDNS[ip]; ok && dom != "" {
		return dom, SourceHosts
	}
	return "", ""
}

func (m *Monitor) dateKeyLocked(at time.Time) string {
	y, mo, d := at.Date()
	if y == m.dateYear && mo == m.dateMonth && d == m.dateDay && m.dateStr != "" {
		return m.dateStr
	}
	m.dateYear, m.dateMonth, m.dateDay = y, mo, d
	m.dateStr = at.Format(dateLayout)
	return m.dateStr
}

func (m *Monitor) ipStringLocked(ip netip.Addr) string {
	if s, ok := m.ipStrCache[ip]; ok {
		return s
	}
	s := ip.String()
	if len(m.ipStrCache) < maxIPStrCache {
		m.ipStrCache[ip] = s
	}
	return s
}

func (m *Monitor) trackDomainlessLocked(fb *flowBinding) {
	if fb.Domain != "" {
		return
	}
	bucket := m.domainlessByIP[fb.DstAddr]
	if bucket == nil {
		bucket = make(map[flowKey]*flowBinding, 2)
		m.domainlessByIP[fb.DstAddr] = bucket
	}
	bucket[fb.Key] = fb
}

func (m *Monitor) untrackDomainlessLocked(fb *flowBinding) {
	if bucket := m.domainlessByIP[fb.DstAddr]; bucket != nil {
		delete(bucket, fb.Key)
		if len(bucket) == 0 {
			delete(m.domainlessByIP, fb.DstAddr)
		}
	}
}

// ObserveConnection records an outbound TCP or UDP activity reported by the OS kernel.
func (m *Monitor) ObserveConnection(pid uint32, proto string, srcIP netip.Addr, srcPort uint16, dstIP netip.Addr, dstPort uint16, at time.Time) {
	if m == nil {
		return
	}
	srcIP = srcIP.Unmap()
	dstIP = dstIP.Unmap()
	if !dstIP.IsValid() || dstIP.IsLoopback() || dstIP.IsUnspecified() || dstIP.IsMulticast() || dstIP == netip.AddrFrom4([4]byte{255, 255, 255, 255}) || dstPort == 0 {
		return
	}
	if at.IsZero() {
		at = time.Now()
	}
	pcode := protoToCode(proto)
	fk := flowKey{Proto: pcode, SrcIP: srcIP, SrcPt: srcPort, DstIP: dstIP, DstPt: dstPort}

	// Fast path: resolve process name/path via independent pidMu before acquiring mu
	// so OpenProcess syscalls never hold mu.
	procName, procPath := m.resolveProcess(pid, at)

	m.mu.Lock()
	defer m.mu.Unlock()

	if existing, ok := m.flowBind[fk]; ok {
		sameFlow := pcode == protoTCP || at.Sub(existing.LastSeen) < udpDedupWindow
		if sameFlow && existing.PID == pid {
			prevSec := existing.LastSeen.Unix()
			existing.LastSeen = at
			if agg, ok := m.liveAgg[existing.AggKey]; ok {
				if at.After(agg.LastSeen) {
					agg.LastSeen = at
				}
			}
			upgraded := false
			if hint, ok := m.flowHost[fk]; ok && sourcePriority(hint.Source) > sourcePriority(existing.DomainSource) {
				m.upgradeFlowDomainLocked(existing, hint.Domain, hint.Source, at)
				upgraded = true
			}
			if upgraded || at.Unix() != prevSec {
				m.rev.Add(1)
			}
			return
		}
		if existing.Domain == "" {
			m.untrackDomainlessLocked(existing)
		}
	}

	domain, domainSrc := "", ""
	if hint, ok := m.flowHost[fk]; ok && at.Sub(hint.At) <= flowStateTTL {
		domain, domainSrc = hint.Domain, hint.Source
	}
	if domain == "" {
		domain, domainSrc = m.lookupDNSLocked(pid, dstIP, at)
	}

	dstIPStr := m.ipStringLocked(dstIP)
	m.nextEventID++
	evID := m.nextEventID
	ev := Event{
		ID:           evID,
		Timestamp:    at,
		PID:          pid,
		Process:      procName,
		ProcessPath:  procPath,
		Protocol:     proto,
		DstIP:        dstIPStr,
		DstPort:      dstPort,
		Domain:       domain,
		DomainSource: domainSrc,
	}
	m.appendLiveEventLocked(ev)

	rec := AggregatedRecord{
		Process:      procName,
		ProcessPath:  procPath,
		Protocol:     proto,
		Domain:       domain,
		DstIP:        dstIPStr,
		DstPort:      dstPort,
		DomainSource: domainSrc,
		Count:        1,
		FirstSeen:    at,
		LastSeen:     at,
	}
	ak := recordKey(rec)
	m.upsertAggLocked(m.liveAgg, ak, rec)
	m.liveUniqueCount.Store(int32(len(m.liveAgg)))

	dateKey := m.dateKeyLocked(at)
	m.upsertDirtyLocked(dateKey, ak, rec)

	fb := &flowBinding{
		Key:          fk,
		DstAddr:      dstIP,
		PID:          pid,
		Process:      procName,
		ProcessPath:  procPath,
		Proto:        proto,
		DstIP:        dstIPStr,
		DstPort:      dstPort,
		Domain:       domain,
		DomainSource: domainSrc,
		EventID:      evID,
		AggKey:       ak,
		DateKey:      dateKey,
		CreatedAt:    at,
		LastSeen:     at,
	}
	m.flowBind[fk] = fb
	if domain == "" {
		m.trackDomainlessLocked(fb)
	}
	m.rev.Add(1)
}

// ObservePacketHost attaches a per-connection SNI or HTTP Host observed from a raw packet.
func (m *Monitor) ObservePacketHost(proto string, srcIP netip.Addr, srcPort uint16, dstIP netip.Addr, dstPort uint16, host, source string, at time.Time) {
	if m == nil {
		return
	}
	dom := normalizeDomain(host)
	if dom == "" {
		return
	}
	srcIP = srcIP.Unmap()
	dstIP = dstIP.Unmap()
	if !srcIP.IsValid() || !dstIP.IsValid() {
		return
	}
	if at.IsZero() {
		at = time.Now()
	}
	fk := flowKey{Proto: protoToCode(proto), SrcIP: srcIP, SrcPt: srcPort, DstIP: dstIP, DstPt: dstPort}

	m.mu.Lock()
	defer m.mu.Unlock()

	if prev, ok := m.flowHost[fk]; !ok || sourcePriority(source) >= sourcePriority(prev.Source) {
		m.flowHost[fk] = flowHostHint{Domain: dom, Source: source, At: at}
	}
	if fb, ok := m.flowBind[fk]; ok {
		upgraded := false
		if sourcePriority(source) > sourcePriority(fb.DomainSource) || (fb.Domain == "" && dom != "") {
			m.upgradeFlowDomainLocked(fb, dom, source, at)
			upgraded = true
		}
		if fb.PID > 0 {
			k := pidIPKey{PID: fb.PID, IP: dstIP}
			if _, exists := m.pidDNS[k]; !exists {
				m.pidDNS[k] = dnsEntry{Domain: dom, Source: source, At: at}
			}
			// O(1) backfill of sibling domainless flows for the same (PID, IP).
			if bucket := m.domainlessByIP[dstIP]; len(bucket) > 0 {
				for _, other := range bucket {
					if other != fb && other.PID == fb.PID && at.Sub(other.LastSeen) <= 30*time.Second {
						m.upgradeFlowDomainLocked(other, dom, source, at)
						upgraded = true
					}
				}
			}
		}
		if upgraded {
			m.rev.Add(1)
		}
	}
}

func (m *Monitor) upgradeFlowDomainLocked(fb *flowBinding, newDomain, newSource string, at time.Time) {
	if fb == nil || newDomain == "" {
		return
	}
	if fb.Domain == newDomain && sourcePriority(fb.DomainSource) >= sourcePriority(newSource) {
		return
	}

	oldKey := fb.AggKey
	oldDomain := fb.Domain
	fb.Domain = newDomain
	fb.DomainSource = newSource
	if oldDomain == "" {
		m.untrackDomainlessLocked(fb)
	}

	// O(1) ring buffer update by contiguous EventID.
	if m.ringCount > 0 && fb.EventID >= m.ringBaseID {
		offset := fb.EventID - m.ringBaseID
		if offset < uint64(m.ringCount) {
			idx := m.ringHead + int(offset)
			if idx >= m.ringCap {
				idx -= m.ringCap
			}
			if m.ring[idx].ID == fb.EventID {
				m.ring[idx].Domain = newDomain
				m.ring[idx].DomainSource = newSource
			}
		}
	}

	newRec := AggregatedRecord{
		Process:      fb.Process,
		ProcessPath:  fb.ProcessPath,
		Protocol:     fb.Proto,
		Domain:       newDomain,
		DstIP:        fb.DstIP,
		DstPort:      fb.DstPort,
		DomainSource: newSource,
		Count:        1,
		FirstSeen:    fb.CreatedAt,
		LastSeen:     at,
	}
	newKey := recordKey(newRec)
	if newKey == oldKey {
		if cur, ok := m.liveAgg[oldKey]; ok {
			cur.DomainSource = newSource
		}
		if bucket, ok := m.dirtyDaily[fb.DateKey]; ok {
			if cur, ok := bucket[oldKey]; ok {
				cur.DomainSource = newSource
			}
		}
		return
	}

	if oldDomain == "" || sourcePriority(newSource) > sourcePriority(SourceDNSETW) {
		m.decrementAggLocked(m.liveAgg, oldKey)
		if bucket, ok := m.dirtyDaily[fb.DateKey]; ok {
			m.decrementAggLocked(bucket, oldKey)
		}
	}
	m.upsertAggLocked(m.liveAgg, newKey, newRec)
	m.liveUniqueCount.Store(int32(len(m.liveAgg)))
	m.upsertDirtyLocked(fb.DateKey, newKey, newRec)
	fb.AggKey = newKey
}

func (m *Monitor) appendLiveEventLocked(ev Event) {
	if m.ring == nil {
		m.ring = make([]Event, m.ringCap)
	}
	if m.ringCount < m.ringCap {
		if m.ringCount == 0 {
			m.ringHead = 0
			m.ringBaseID = ev.ID
		}
		idx := m.ringHead + m.ringCount
		if idx >= m.ringCap {
			idx -= m.ringCap
		}
		m.ring[idx] = ev
		m.ringCount++
		m.liveEventCount.Store(int32(m.ringCount))
		return
	}
	// Ring is full: overwrite oldest slot in O(1), zero memmove.
	m.ring[m.ringHead] = ev
	m.ringHead++
	if m.ringHead >= m.ringCap {
		m.ringHead = 0
	}
	m.ringBaseID = m.ring[m.ringHead].ID
}

func (m *Monitor) upsertAggLocked(target map[string]*AggregatedRecord, key string, delta AggregatedRecord) {
	if cur, ok := target[key]; ok {
		cur.Count += delta.Count
		if cur.ProcessPath == "" && delta.ProcessPath != "" {
			cur.ProcessPath = delta.ProcessPath
		}
		if sourcePriority(delta.DomainSource) > sourcePriority(cur.DomainSource) {
			cur.DomainSource = delta.DomainSource
		}
		if !delta.FirstSeen.IsZero() && (cur.FirstSeen.IsZero() || delta.FirstSeen.Before(cur.FirstSeen)) {
			cur.FirstSeen = delta.FirstSeen
		}
		if delta.LastSeen.After(cur.LastSeen) {
			cur.LastSeen = delta.LastSeen
		}
		return
	}
	cp := delta
	target[key] = &cp
}

func (m *Monitor) decrementAggLocked(target map[string]*AggregatedRecord, key string) {
	cur, ok := target[key]
	if !ok {
		return
	}
	if cur.Count <= 1 {
		delete(target, key)
		return
	}
	cur.Count--
}

func (m *Monitor) upsertDirtyLocked(dateKey, aggKey string, delta AggregatedRecord) {
	bucket, ok := m.dirtyDaily[dateKey]
	if !ok {
		bucket = make(map[string]*AggregatedRecord, 64)
		m.dirtyDaily[dateKey] = bucket
	}
	m.upsertAggLocked(bucket, aggKey, delta)
}

func (m *Monitor) gcCaches(now time.Time) {
	m.mu.Lock()
	for k, e := range m.pidDNS {
		if now.Sub(e.At) > dnsCacheTTL {
			delete(m.pidDNS, k)
		}
	}
	for k, e := range m.globalDNS {
		if now.Sub(e.At) > dnsCacheTTL {
			delete(m.globalDNS, k)
		}
	}
	for k, fb := range m.flowBind {
		if now.Sub(fb.LastSeen) > flowStateTTL {
			if fb.Domain == "" {
				m.untrackDomainlessLocked(fb)
			}
			delete(m.flowBind, k)
		}
	}
	for k, fh := range m.flowHost {
		if now.Sub(fh.At) > flowStateTTL {
			delete(m.flowHost, k)
		}
	}
	if len(m.flowBind) > maxTrackedFlows {
		for k, fb := range m.flowBind {
			if fb.Domain == "" {
				m.untrackDomainlessLocked(fb)
			}
			delete(m.flowBind, k)
			if len(m.flowBind) <= maxTrackedFlows/2 {
				break
			}
		}
	}
	if len(m.pidDNS) > maxTrackedDNS {
		for k := range m.pidDNS {
			delete(m.pidDNS, k)
			if len(m.pidDNS) <= maxTrackedDNS/2 {
				break
			}
		}
	}
	if len(m.flowHost) > maxTrackedFlows {
		for k := range m.flowHost {
			delete(m.flowHost, k)
			if len(m.flowHost) <= maxTrackedFlows/2 {
				break
			}
		}
	}
	if len(m.globalDNS) > maxTrackedDNS {
		for k := range m.globalDNS {
			delete(m.globalDNS, k)
			if len(m.globalDNS) <= maxTrackedDNS/2 {
				break
			}
		}
	}
	if len(m.liveAgg) > maxLiveAgg {
		for k, r := range m.liveAgg {
			if now.Sub(r.LastSeen) > 2*time.Hour {
				delete(m.liveAgg, k)
			}
			if len(m.liveAgg) <= maxLiveAgg/2 {
				break
			}
		}
		// Hard-cap fallback when >maxLiveAgg distinct tuples occur within 2h:
		// evict the oldest entries by LastSeen so memory stays bounded.
		if len(m.liveAgg) > maxLiveAgg {
			type keyAge struct {
				k  string
				at time.Time
			}
			aged := make([]keyAge, 0, len(m.liveAgg))
			for k, r := range m.liveAgg {
				aged = append(aged, keyAge{k: k, at: r.LastSeen})
			}
			slices.SortFunc(aged, func(a, b keyAge) int { return a.at.Compare(b.at) })
			dropN := len(m.liveAgg) - maxLiveAgg/2
			for i := 0; i < dropN && i < len(aged); i++ {
				delete(m.liveAgg, aged[i].k)
			}
		}
		m.liveUniqueCount.Store(int32(len(m.liveAgg)))
		m.rev.Add(1)
	}
	if len(m.ipStrCache) >= maxIPStrCache {
		clear(m.ipStrCache)
	}
	m.mu.Unlock()

	m.pidMu.Lock()
	if len(m.pidInfo) > maxTrackedPIDs {
		for k, v := range m.pidInfo {
			if now.Sub(v.UpdatedAt) > 30*time.Minute {
				delete(m.pidInfo, k)
			}
		}
	}
	m.pidMu.Unlock()
}
