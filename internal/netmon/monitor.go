package netmon

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	dnsCacheTTL     = 10 * time.Minute
	flowStateTTL    = 5 * time.Minute
	udpDedupWindow  = 5 * time.Second
	maxTrackedFlows = 16384
	maxTrackedDNS   = 16384
	maxTrackedPIDs  = 8192
)

type flowKey struct {
	Proto string
	SrcIP netip.Addr
	SrcPt uint16
	DstIP netip.Addr
	DstPt uint16
}

type procInfo struct {
	Name      string
	Path      string
	UpdatedAt time.Time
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

// Monitor observes local process network requests (domains and IPs) using native
// OS telemetry, completely independent of any proxy software.
type Monitor struct {
	cfg     Config
	store   *HistoryStore
	backend captureBackend

	stateMu   sync.Mutex
	running   bool
	sniOn     bool
	startedAt time.Time
	lastErr   string
	stopCh    chan struct{}
	bgWg      sync.WaitGroup

	mu          sync.RWMutex
	nextEventID uint64
	pidInfo     map[uint32]procInfo
	pidDNS      map[pidIPKey]dnsEntry
	globalDNS   map[netip.Addr]dnsEntry
	hostsDNS    map[netip.Addr]string
	flowBind    map[flowKey]*flowBinding
	flowHost    map[flowKey]flowHostHint

	liveEvents []Event
	liveAgg    map[string]*AggregatedRecord
	dirtyDaily map[string]map[string]*AggregatedRecord

	preloadedDNS atomic.Int32
	evKernelNet  atomic.Uint64
	evDNSClient  atomic.Uint64
	evPacket     atomic.Uint64
	sniHits      atomic.Uint64
}

// New creates a Monitor backed by the current platform's native capture backend.
func New(cfg Config) *Monitor {
	return newWithBackend(cfg, newPlatformBackend())
}

func newWithBackend(cfg Config, backend captureBackend) *Monitor {
	cfg = cfg.normalized()
	return &Monitor{
		cfg:        cfg,
		store:      NewHistoryStore(cfg.DataDir),
		backend:    backend,
		sniOn:      cfg.EnablePacketSNI,
		pidInfo:    make(map[uint32]procInfo, 256),
		pidDNS:     make(map[pidIPKey]dnsEntry, 256),
		globalDNS:  make(map[netip.Addr]dnsEntry, 256),
		hostsDNS:   make(map[netip.Addr]string, 64),
		flowBind:   make(map[flowKey]*flowBinding, 512),
		flowHost:   make(map[flowKey]flowHostHint, 256),
		liveAgg:    make(map[string]*AggregatedRecord, 256),
		dirtyDaily: make(map[string]map[string]*AggregatedRecord, 2),
	}
}

func (m *Monitor) Supported() bool {
	return m != nil && m.backend != nil && m.backend.Supported()
}

// Start begins capturing local process network activity and periodic history persistence.
func (m *Monitor) Start() error {
	if m == nil {
		return nil
	}
	m.stateMu.Lock()
	defer m.stateMu.Unlock()

	if m.running {
		return nil
	}
	if m.backend == nil || !m.backend.Supported() {
		m.lastErr = "当前系统不支持本地网络请求监控（仅支持 Windows）"
		return fmt.Errorf("%s", m.lastErr)
	}

	_ = m.store.Prune(time.Now(), m.cfg.RetentionDays)

	if count := m.backend.PreloadSystemState(m); count > 0 {
		m.preloadedDNS.Store(int32(count))
	}

	if err := m.backend.Start(m, m.sniOn); err != nil {
		m.lastErr = err.Error()
		return err
	}

	m.running = true
	m.startedAt = time.Now()
	m.lastErr = ""
	m.stopCh = make(chan struct{})

	stopCh := m.stopCh
	m.bgWg.Add(1)
	go func() {
		defer m.bgWg.Done()
		m.backgroundLoop(stopCh)
	}()
	return nil
}

// Stop halts live capture cleanly and flushes all pending history records to disk.
func (m *Monitor) Stop() {
	if m == nil {
		return
	}
	m.stateMu.Lock()
	if !m.running {
		m.stateMu.Unlock()
		_ = m.Flush()
		return
	}
	m.running = false
	stopCh := m.stopCh
	m.stopCh = nil
	m.stateMu.Unlock()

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
			return err
		}
	}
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
	m.liveEvents = nil
	m.liveAgg = make(map[string]*AggregatedRecord, 128)
	m.flowBind = make(map[flowKey]*flowBinding, 256)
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

	m.mu.RLock()
	st.LiveEventCount = len(m.liveEvents)
	st.LiveUniqueCount = len(m.liveAgg)
	m.mu.RUnlock()

	st.KernelNetEvents = m.evKernelNet.Load()
	st.DNSEvents = m.evDNSClient.Load()
	st.PacketEvents = m.evPacket.Load()
	st.SNIHits = m.sniHits.Load()
	st.PreloadedDNS = int(m.preloadedDNS.Load())
	return st
}

// LiveSnapshot returns filtered live events (newest first), deduplicated records,
// and per-program summaries.
func (m *Monitor) LiveSnapshot(filter Filter) LiveSnapshot {
	if m == nil {
		return LiveSnapshot{}
	}
	snap := LiveSnapshot{Status: m.Status()}

	m.mu.RLock()
	events := make([]Event, 0, min(len(m.liveEvents), 256))
	for i := len(m.liveEvents) - 1; i >= 0; i-- {
		e := m.liveEvents[i]
		if matchesFilter(e.Process, e.ProcessPath, e.Protocol, e.Domain, e.DstIP, e.DstPort, filter) {
			events = append(events, e)
		}
	}
	records := make([]AggregatedRecord, 0, len(m.liveAgg))
	for _, r := range m.liveAgg {
		records = append(records, *r)
	}
	m.mu.RUnlock()

	records = consolidateEmptyDomainRecords(records)
	filteredRecords := make([]AggregatedRecord, 0, len(records))
	for _, r := range records {
		if matchesFilter(r.Process, r.ProcessPath, r.Protocol, r.Domain, r.DstIP, r.DstPort, filter) {
			filteredRecords = append(filteredRecords, r)
		}
	}
	records = filteredRecords

	sort.Slice(records, func(i, j int) bool {
		if !records[i].LastSeen.Equal(records[j].LastSeen) {
			return records[i].LastSeen.After(records[j].LastSeen)
		}
		if records[i].Count != records[j].Count {
			return records[i].Count > records[j].Count
		}
		return records[i].Process < records[j].Process
	})
	snap.Events = events
	snap.Records = records
	snap.Programs = buildProgramSummaries(records)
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
	m.mu.Lock()
	m.pidInfo[pid] = procInfo{Name: name, Path: fullPath, UpdatedAt: at}
	m.mu.Unlock()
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
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, ip := range ips {
		ip = ip.Unmap()
		if !ip.IsValid() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
			continue
		}
		if pid > 0 {
			k := pidIPKey{PID: pid, IP: ip}
			if cur, ok := m.pidDNS[k]; !ok || sourcePriority(source) >= sourcePriority(cur.Source) || at.Sub(cur.At) > 2*time.Second {
				m.pidDNS[k] = dnsEntry{Domain: dom, Source: source, At: at}
			}
		}
		if cur, ok := m.globalDNS[ip]; !ok || sourcePriority(source) >= sourcePriority(cur.Source) || at.Sub(cur.At) > 2*time.Second {
			m.globalDNS[ip] = dnsEntry{Domain: dom, Source: source, At: at}
		}
		// Backfill recent domainless flows for the same process (or same IP if global)
		// that opened moments before DNS refreshed (common with UDP/QUIC).
		ipStr := ip.String()
		for _, fb := range m.flowBind {
			if fb.Domain == "" && fb.DstIP == ipStr && at.Sub(fb.LastSeen) <= 30*time.Second {
				if pid == 0 || fb.PID == pid {
					m.upgradeFlowDomainLocked(fb, dom, source, at)
				}
			}
		}
	}
}

func (m *Monitor) resolveProcessLocked(pid uint32, now time.Time) (string, string) {
	if pid == 0 {
		return "System", ""
	}
	if pid == 4 {
		return "System", ""
	}
	if info, ok := m.pidInfo[pid]; ok && info.Name != "" {
		return info.Name, info.Path
	}
	if m.backend != nil {
		name, path := m.backend.QueryProcess(pid)
		if name != "" {
			m.pidInfo[pid] = procInfo{Name: name, Path: path, UpdatedAt: now}
			return name, path
		}
	}
	return fmt.Sprintf("PID:%d", pid), ""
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
	fk := flowKey{Proto: proto, SrcIP: srcIP, SrcPt: srcPort, DstIP: dstIP, DstPt: dstPort}

	m.mu.Lock()
	defer m.mu.Unlock()

	if existing, ok := m.flowBind[fk]; ok {
		// Same TCP connection or recent UDP burst: refresh LastSeen without spamming duplicate rows.
		sameFlow := proto == "TCP" || at.Sub(existing.LastSeen) < udpDedupWindow
		if sameFlow && existing.PID == pid {
			existing.LastSeen = at
			if agg, ok := m.liveAgg[existing.AggKey]; ok {
				if at.After(agg.LastSeen) {
					agg.LastSeen = at
				}
			}
			// Check if an SNI/HTTP hint arrived before or after and upgrade if stronger.
			if hint, ok := m.flowHost[fk]; ok && sourcePriority(hint.Source) > sourcePriority(existing.DomainSource) {
				m.upgradeFlowDomainLocked(existing, hint.Domain, hint.Source, at)
			}
			return
		}
	}

	procName, procPath := m.resolveProcessLocked(pid, at)
	domain, domainSrc := "", ""
	if hint, ok := m.flowHost[fk]; ok && at.Sub(hint.At) <= flowStateTTL {
		domain, domainSrc = hint.Domain, hint.Source
	}
	if domain == "" {
		domain, domainSrc = m.lookupDNSLocked(pid, dstIP, at)
	}

	dstIPStr := dstIP.String()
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

	dateKey := at.Format(dateLayout)
	m.upsertDirtyLocked(dateKey, ak, rec)

	m.flowBind[fk] = &flowBinding{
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
	fk := flowKey{Proto: proto, SrcIP: srcIP, SrcPt: srcPort, DstIP: dstIP, DstPt: dstPort}

	m.mu.Lock()
	defer m.mu.Unlock()

	if prev, ok := m.flowHost[fk]; !ok || sourcePriority(source) >= sourcePriority(prev.Source) {
		m.flowHost[fk] = flowHostHint{Domain: dom, Source: source, At: at}
	}
	if fb, ok := m.flowBind[fk]; ok {
		if sourcePriority(source) > sourcePriority(fb.DomainSource) || (fb.Domain == "" && dom != "") {
			m.upgradeFlowDomainLocked(fb, dom, source, at)
		}
		// Seed per-process fallback so sibling/pre-existing sockets of the same
		// process to the same IP inherit the domain unless they have their own SNI/DNS.
		if fb.PID > 0 {
			k := pidIPKey{PID: fb.PID, IP: dstIP}
			if _, exists := m.pidDNS[k]; !exists {
				m.pidDNS[k] = dnsEntry{Domain: dom, Source: source, At: at}
			}
			dstStr := dstIP.String()
			for _, other := range m.flowBind {
				if other != fb && other.PID == fb.PID && other.DstIP == dstStr && other.Domain == "" && at.Sub(other.LastSeen) <= 30*time.Second {
					m.upgradeFlowDomainLocked(other, dom, source, at)
				}
			}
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

	// Update matching event in live ring buffer (usually near the tail).
	for i := len(m.liveEvents) - 1; i >= 0; i-- {
		if m.liveEvents[i].ID == fb.EventID {
			m.liveEvents[i].Domain = newDomain
			m.liveEvents[i].DomainSource = newSource
			break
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

	// Move this single flow's count out of the old (empty or wrong-CDN) key into the accurate SNI/HTTP key.
	if oldDomain == "" || sourcePriority(newSource) > sourcePriority(SourceDNSETW) {
		m.decrementAggLocked(m.liveAgg, oldKey)
		if bucket, ok := m.dirtyDaily[fb.DateKey]; ok {
			m.decrementAggLocked(bucket, oldKey)
		}
	}
	m.upsertAggLocked(m.liveAgg, newKey, newRec)
	m.upsertDirtyLocked(fb.DateKey, newKey, newRec)
	fb.AggKey = newKey
}

func (m *Monitor) appendLiveEventLocked(ev Event) {
	m.liveEvents = append(m.liveEvents, ev)
	maxN := m.cfg.MaxLiveEvents
	if len(m.liveEvents) > maxN {
		drop := len(m.liveEvents) - maxN
		copy(m.liveEvents, m.liveEvents[drop:])
		m.liveEvents = m.liveEvents[:maxN]
	}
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
	defer m.mu.Unlock()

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
			delete(m.flowBind, k)
		}
	}
	for k, fh := range m.flowHost {
		if now.Sub(fh.At) > flowStateTTL {
			delete(m.flowHost, k)
		}
	}
	if len(m.flowBind) > maxTrackedFlows {
		for k := range m.flowBind {
			delete(m.flowBind, k)
			if len(m.flowBind) <= maxTrackedFlows/2 {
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
	if len(m.pidInfo) > maxTrackedPIDs {
		for k, v := range m.pidInfo {
			if now.Sub(v.UpdatedAt) > 30*time.Minute {
				delete(m.pidInfo, k)
			}
		}
	}
}
