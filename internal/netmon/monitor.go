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
	rateActiveSecs  = 4
	maxTrackedFlows = 16384
	maxTrackedDNS   = 16384
	maxTrackedPIDs  = 8192
	maxLiveAgg      = 10000
	maxIPStrCache   = 4096
)

type trafficBucket struct {
	sec int64
	tx  uint64
	rx  uint64
}

// rateMeter tracks sliding-window upload/download throughput (bytes/sec) and
// cumulative byte totals in O(1) with zero heap allocations.
type rateMeter struct {
	buckets     [4]trafficBucket
	firstActive int64
	lastActive  int64
	totalTX     uint64
	totalRX     uint64
}

func (r *rateMeter) add(sec int64, tx, rx uint64) {
	if tx == 0 && rx == 0 {
		return
	}
	if r.firstActive == 0 || sec < r.firstActive {
		r.firstActive = sec
	}
	if sec > r.lastActive {
		r.lastActive = sec
	}
	slot := &r.buckets[sec&3]
	if slot.sec != sec {
		slot.sec = sec
		slot.tx = 0
		slot.rx = 0
	}
	slot.tx += tx
	slot.rx += rx
	r.totalTX += tx
	r.totalRX += rx
}

func (r *rateMeter) subtractFrom(src *rateMeter) {
	if r == nil || src == nil {
		return
	}
	for i := range src.buckets {
		sb := src.buckets[i]
		if sb.sec == 0 || (sb.tx == 0 && sb.rx == 0) {
			continue
		}
		dst := &r.buckets[sb.sec&3]
		if dst.sec == sb.sec {
			if dst.tx > sb.tx {
				dst.tx -= sb.tx
			} else {
				dst.tx = 0
			}
			if dst.rx > sb.rx {
				dst.rx -= sb.rx
			} else {
				dst.rx = 0
			}
		}
	}
	if r.totalTX > src.totalTX {
		r.totalTX -= src.totalTX
	} else {
		r.totalTX = 0
	}
	if r.totalRX > src.totalRX {
		r.totalRX -= src.totalRX
	} else {
		r.totalRX = 0
	}
}

func (r *rateMeter) mergeFrom(src *rateMeter) {
	if r == nil || src == nil {
		return
	}
	if src.firstActive > 0 && (r.firstActive == 0 || src.firstActive < r.firstActive) {
		r.firstActive = src.firstActive
	}
	if src.lastActive > r.lastActive {
		r.lastActive = src.lastActive
	}
	for i := range src.buckets {
		sb := src.buckets[i]
		if sb.sec == 0 || (sb.tx == 0 && sb.rx == 0) {
			continue
		}
		dst := &r.buckets[sb.sec&3]
		if dst.sec != sb.sec {
			if sb.sec > dst.sec {
				*dst = sb
			}
		} else {
			dst.tx += sb.tx
			dst.rx += sb.rx
		}
	}
	r.totalTX += src.totalTX
	r.totalRX += src.totalRX
}

func (r *rateMeter) rates(now time.Time) (upBPS, downBPS float64) {
	if r == nil || r.lastActive == 0 {
		return 0, 0
	}
	nowSec := now.Unix()
	if nowSec-r.lastActive > 2 || nowSec < r.lastActive-1 {
		return 0, 0
	}
	var sumTX, sumRX uint64
	minSec := nowSec - 2
	for i := range r.buckets {
		b := r.buckets[i]
		if b.sec >= minSec && b.sec <= nowSec {
			sumTX += b.tx
			sumRX += b.rx
		}
	}
	if sumTX == 0 && sumRX == 0 {
		return 0, 0
	}
	frac := float64(now.Nanosecond()) / 1e9
	span := 2.0 + frac
	if r.firstActive > minSec && r.firstActive <= nowSec {
		activeSpan := float64(nowSec-r.firstActive) + frac
		if activeSpan < 1.0 {
			activeSpan = 1.0
		}
		if activeSpan < span {
			span = activeSpan
		}
	}
	return float64(sumTX) / span, float64(sumRX) / span
}

// TrafficSample carries batched TX/RX byte deltas for a single 5-tuple.
type TrafficSample struct {
	Proto uint8
	AddrA netip.Addr
	PortA uint16
	AddrB netip.Addr
	PortB uint16
	TX    uint64
	RX    uint64
}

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
	SrcIP        string
	DstIP        string
	DstPort      uint16
	Domain       string
	DomainSource string
	RoutePath    string
	RouteKind    string
	RouteDetail  string
	EventID      uint64
	AggKey       string
	DateKey      string
	CreatedAt    time.Time
	LastSeen     time.Time
	rate         rateMeter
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

type trafficFlusher interface {
	HasPendingTraffic() bool
	FlushTraffic(m *Monitor, now time.Time)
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
	flowByEventID  map[uint64]*flowBinding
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
	aggRates   map[string]*rateMeter
	dirtyDaily map[string]map[string]*AggregatedRecord

	// Revision-keyed LiveSnapshot cache so 60fps UI frames & repeated queries
	// with unchanged state return in ~100ns with zero heap allocations.
	snapCacheMu     sync.Mutex
	lastSnapValid   bool
	lastSnapRev     uint64
	lastSnapSec     int64
	lastSnapHadRate bool
	lastSnapFilter  Filter
	lastSnap        LiveSnapshot

	routeResolver   atomic.Pointer[RouteResolver]
	lastTrafficSec  atomic.Int64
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
		flowByEventID:  make(map[uint64]*flowBinding, 512),
		domainlessByIP: make(map[netip.Addr]map[flowKey]*flowBinding, 128),
		flowHost:       make(map[flowKey]flowHostHint, 256),
		ipStrCache:     make(map[netip.Addr]string, 256),
		ringCap:        cfg.MaxLiveEvents,
		liveAgg:        make(map[string]*AggregatedRecord, 256),
		aggRates:       make(map[string]*rateMeter, 256),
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

// SetRouteResolver installs a lock-free callback that resolves the outbound
// routing path for observed connections.
func (m *Monitor) SetRouteResolver(fn RouteResolver) {
	if m == nil {
		return
	}
	if fn == nil {
		m.routeResolver.Store(nil)
		return
	}
	m.routeResolver.Store(&fn)
}

func (m *Monitor) resolveRoute(q RouteQuery) RouteInfo {
	if m == nil {
		return RouteInfo{}
	}
	ptr := m.routeResolver.Load()
	if ptr == nil || *ptr == nil {
		return RouteInfo{}
	}
	return (*ptr)(q)
}

// HasActiveTraffic reports whether any flow transferred bytes recently enough
// that displayed per-flow speeds may still be non-zero or decaying.
func (m *Monitor) HasActiveTraffic(now time.Time) bool {
	if m == nil {
		return false
	}
	if flusher, ok := m.backend.(trafficFlusher); ok && flusher.HasPendingTraffic() {
		return true
	}
	last := m.lastTrafficSec.Load()
	if last == 0 {
		return false
	}
	delta := now.Unix() - last
	return delta >= -1 && delta <= rateActiveSecs
}

// BackfillEmptyRoutes populates missing RoutePath metadata on live records once
// the host routing context becomes ready after startup.
func (m *Monitor) BackfillEmptyRoutes() {
	if m == nil {
		return
	}
	ptr := m.routeResolver.Load()
	if ptr == nil || *ptr == nil {
		return
	}
	fn := *ptr
	m.mu.Lock()
	changed := false
	for _, fb := range m.flowBind {
		if fb.RoutePath != "" {
			continue
		}
		ri := fn(RouteQuery{
			PID:         fb.PID,
			Process:     fb.Process,
			ProcessPath: fb.ProcessPath,
			Protocol:    fb.Proto,
			SrcIP:       fb.Key.SrcIP,
			SrcPort:     fb.Key.SrcPt,
			DstIP:       fb.DstAddr,
			DstPort:     fb.DstPort,
			Domain:      fb.Domain,
		})
		if ri.Path == "" {
			continue
		}
		fb.RoutePath = ri.Path
		fb.RouteKind = ri.Kind
		fb.RouteDetail = ri.Detail
		changed = true
		if m.ringCount > 0 && fb.EventID >= m.ringBaseID {
			offset := fb.EventID - m.ringBaseID
			if offset < uint64(m.ringCount) {
				idx := m.ringHead + int(offset)
				if idx >= m.ringCap {
					idx -= m.ringCap
				}
				if m.ring[idx].ID == fb.EventID && m.ring[idx].RoutePath == "" {
					m.ring[idx].RoutePath = ri.Path
					m.ring[idx].RouteKind = ri.Kind
					m.ring[idx].RouteDetail = ri.Detail
				}
			}
		}
		if agg, ok := m.liveAgg[fb.AggKey]; ok && agg.RoutePath == "" {
			agg.RoutePath = ri.Path
			agg.RouteKind = ri.Kind
			agg.RouteDetail = ri.Detail
		}
		if bucket, ok := m.dirtyDaily[fb.DateKey]; ok {
			if agg, ok := bucket[fb.AggKey]; ok && agg.RoutePath == "" {
				agg.RoutePath = ri.Path
				agg.RouteKind = ri.Kind
				agg.RouteDetail = ri.Detail
			}
		}
	}
	if changed {
		m.rev.Add(1)
	}
	m.mu.Unlock()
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
	if flusher, ok := m.backend.(trafficFlusher); ok && flusher.HasPendingTraffic() {
		flusher.FlushTraffic(m, time.Now())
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
	m.aggRates = make(map[string]*rateMeter, 128)
	m.flowBind = make(map[flowKey]*flowBinding, 256)
	m.flowByEventID = make(map[uint64]*flowBinding, 256)
	m.domainlessByIP = make(map[netip.Addr]map[flowKey]*flowBinding, 64)
	m.lastTrafficSec.Store(0)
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
	now := time.Now()
	if flusher, ok := m.backend.(trafficFlusher); ok && flusher.HasPendingTraffic() {
		flusher.FlushTraffic(m, now)
	}
	nowSec := now.Unix()
	activeRates := m.HasActiveTraffic(now)
	rev := m.rev.Load()
	m.snapCacheMu.Lock()
	if m.lastSnapValid && m.lastSnapRev == rev && m.lastSnapFilter == filter &&
		((!activeRates && !m.lastSnapHadRate) || m.lastSnapSec == nowSec) {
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
	hadRate := false
	events := make([]Event, 0, min(m.ringCount, 256))
	for k := m.ringCount - 1; k >= 0; k-- {
		idx := m.ringHead + k
		if idx >= m.ringCap {
			idx -= m.ringCap
		}
		e := m.ring[idx]
		if !cf.matches(e.Process, e.ProcessPath, e.Protocol, e.Domain, e.DstIP, e.RoutePath, e.DstPort) {
			continue
		}
		if activeRates {
			if fb, ok := m.flowByEventID[e.ID]; ok {
				up, down := fb.rate.rates(now)
				e.SpeedUpBPS = up
				e.SpeedDownBPS = down
				if up > 0 || down > 0 {
					hadRate = true
				}
			}
		}
		events = append(events, e)
	}
	records := make([]AggregatedRecord, 0, len(m.liveAgg))
	for key, r := range m.liveAgg {
		rec := *r
		if activeRates {
			if rm, ok := m.aggRates[key]; ok {
				up, down := rm.rates(now)
				rec.SpeedUpBPS = up
				rec.SpeedDownBPS = down
				if up > 0 || down > 0 {
					hadRate = true
				}
			}
		}
		records = append(records, rec)
	}
	m.mu.RUnlock()

	records = consolidateEmptyDomainRecords(records)
	if cf.queryLower != "" || cf.proto != "" || cf.domainOnly {
		writeIdx := 0
		for i := range records {
			r := &records[i]
			if cf.matches(r.Process, r.ProcessPath, r.Protocol, r.Domain, r.DstIP, r.RoutePath, r.DstPort) {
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
		m.lastSnapSec = nowSec
		m.lastSnapHadRate = hadRate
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
		delete(m.flowByEventID, existing.EventID)
	}

	domain, domainSrc := "", ""
	if hint, ok := m.flowHost[fk]; ok && at.Sub(hint.At) <= flowStateTTL {
		domain, domainSrc = hint.Domain, hint.Source
	}
	if domain == "" {
		domain, domainSrc = m.lookupDNSLocked(pid, dstIP, at)
	}

	srcIPStr := ""
	if srcIP.IsValid() && !srcIP.IsUnspecified() {
		srcIPStr = m.ipStringLocked(srcIP)
	}
	dstIPStr := m.ipStringLocked(dstIP)
	route := m.resolveRoute(RouteQuery{
		PID:         pid,
		Process:     procName,
		ProcessPath: procPath,
		Protocol:    proto,
		SrcIP:       srcIP,
		SrcPort:     srcPort,
		DstIP:       dstIP,
		DstPort:     dstPort,
		Domain:      domain,
	})
	m.nextEventID++
	evID := m.nextEventID
	ev := Event{
		ID:           evID,
		Timestamp:    at,
		PID:          pid,
		Process:      procName,
		ProcessPath:  procPath,
		Protocol:     proto,
		SrcIP:        srcIPStr,
		DstIP:        dstIPStr,
		DstPort:      dstPort,
		Domain:       domain,
		DomainSource: domainSrc,
		RoutePath:    route.Path,
		RouteKind:    route.Kind,
		RouteDetail:  route.Detail,
	}
	m.appendLiveEventLocked(ev)

	rec := AggregatedRecord{
		Process:      procName,
		ProcessPath:  procPath,
		Protocol:     proto,
		Domain:       domain,
		SrcIP:        srcIPStr,
		DstIP:        dstIPStr,
		DstPort:      dstPort,
		DomainSource: domainSrc,
		RoutePath:    route.Path,
		RouteKind:    route.Kind,
		RouteDetail:  route.Detail,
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
		SrcIP:        srcIPStr,
		DstIP:        dstIPStr,
		DstPort:      dstPort,
		Domain:       domain,
		DomainSource: domainSrc,
		RoutePath:    route.Path,
		RouteKind:    route.Kind,
		RouteDetail:  route.Detail,
		EventID:      evID,
		AggKey:       ak,
		DateKey:      dateKey,
		CreatedAt:    at,
		LastSeen:     at,
	}
	m.flowBind[fk] = fb
	m.flowByEventID[evID] = fb
	if domain == "" {
		m.trackDomainlessLocked(fb)
	}
	m.rev.Add(1)
}

// ObserveTraffic records uploaded/downloaded byte deltas for a single observed
// flow. Either endpoint orientation (local->remote or remote->local) matches.
func (m *Monitor) ObserveTraffic(proto string, addrA netip.Addr, portA uint16, addrB netip.Addr, portB uint16, txBytes, rxBytes uint64, at time.Time) {
	if m == nil || (txBytes == 0 && rxBytes == 0) {
		return
	}
	m.ObserveTrafficBatch([]TrafficSample{{
		Proto: protoToCode(proto),
		AddrA: addrA.Unmap(),
		PortA: portA,
		AddrB: addrB.Unmap(),
		PortB: portB,
		TX:    txBytes,
		RX:    rxBytes,
	}}, at)
}

// ObserveTrafficBatch applies a batch of per-flow TX/RX byte counts under one lock.
func (m *Monitor) ObserveTrafficBatch(samples []TrafficSample, at time.Time) {
	if m == nil || len(samples) == 0 {
		return
	}
	if at.IsZero() {
		at = time.Now()
	}
	sec := at.Unix()

	m.mu.Lock()
	matched := false
	for _, s := range samples {
		if s.TX == 0 && s.RX == 0 {
			continue
		}
		fk := flowKey{Proto: s.Proto, SrcIP: s.AddrA, SrcPt: s.PortA, DstIP: s.AddrB, DstPt: s.PortB}
		fb, ok := m.flowBind[fk]
		if !ok {
			fkRev := flowKey{Proto: s.Proto, SrcIP: s.AddrB, SrcPt: s.PortB, DstIP: s.AddrA, DstPt: s.PortA}
			fb, ok = m.flowBind[fkRev]
		}
		if !ok || fb == nil {
			continue
		}
		matched = true
		fb.LastSeen = at
		fb.rate.add(sec, s.TX, s.RX)

		rm := m.aggRates[fb.AggKey]
		if rm == nil {
			rm = &rateMeter{}
			m.aggRates[fb.AggKey] = rm
		}
		rm.add(sec, s.TX, s.RX)

		if agg, ok := m.liveAgg[fb.AggKey]; ok {
			agg.BytesUp += s.TX
			agg.BytesDown += s.RX
			if at.After(agg.LastSeen) {
				agg.LastSeen = at
			}
		}
		dateKey := m.dateKeyLocked(at)
		fb.DateKey = dateKey
		bucket, ok := m.dirtyDaily[dateKey]
		if !ok {
			bucket = make(map[string]*AggregatedRecord, 64)
			m.dirtyDaily[dateKey] = bucket
		}
		if agg, ok := bucket[fb.AggKey]; ok {
			agg.BytesUp += s.TX
			agg.BytesDown += s.RX
			if at.After(agg.LastSeen) {
				agg.LastSeen = at
			}
		} else {
			// Post-flush traffic on an already-established long-lived connection:
			// record Count=0 so HistoryStore.MergeDay accumulates bytes without
			// double-counting connection attempts.
			bucket[fb.AggKey] = &AggregatedRecord{
				Process:      fb.Process,
				ProcessPath:  fb.ProcessPath,
				Protocol:     fb.Proto,
				Domain:       fb.Domain,
				SrcIP:        fb.SrcIP,
				DstIP:        fb.DstIP,
				DstPort:      fb.DstPort,
				DomainSource: fb.DomainSource,
				RoutePath:    fb.RoutePath,
				RouteKind:    fb.RouteKind,
				RouteDetail:  fb.RouteDetail,
				BytesUp:      s.TX,
				BytesDown:    s.RX,
				Count:        0,
				FirstSeen:    fb.CreatedAt,
				LastSeen:     at,
			}
		}
		if m.ringCount > 0 && fb.EventID >= m.ringBaseID {
			offset := fb.EventID - m.ringBaseID
			if offset < uint64(m.ringCount) {
				idx := m.ringHead + int(offset)
				if idx >= m.ringCap {
					idx -= m.ringCap
				}
				if m.ring[idx].ID == fb.EventID {
					m.ring[idx].BytesUp += s.TX
					m.ring[idx].BytesDown += s.RX
				}
			}
		}
	}
	if matched {
		if prev := m.lastTrafficSec.Load(); sec > prev {
			m.lastTrafficSec.Store(sec)
		}
		m.rev.Add(1)
	}
	m.mu.Unlock()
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
	if route := m.resolveRoute(RouteQuery{
		PID:         fb.PID,
		Process:     fb.Process,
		ProcessPath: fb.ProcessPath,
		Protocol:    fb.Proto,
		SrcIP:       fb.Key.SrcIP,
		SrcPort:     fb.Key.SrcPt,
		DstIP:       fb.DstAddr,
		DstPort:     fb.DstPort,
		Domain:      newDomain,
	}); route.Path != "" {
		fb.RoutePath = route.Path
		fb.RouteKind = route.Kind
		fb.RouteDetail = route.Detail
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
				if fb.RoutePath != "" {
					m.ring[idx].RoutePath = fb.RoutePath
					m.ring[idx].RouteKind = fb.RouteKind
					m.ring[idx].RouteDetail = fb.RouteDetail
				}
			}
		}
	}

	newRec := AggregatedRecord{
		Process:      fb.Process,
		ProcessPath:  fb.ProcessPath,
		Protocol:     fb.Proto,
		Domain:       newDomain,
		SrcIP:        fb.SrcIP,
		DstIP:        fb.DstIP,
		DstPort:      fb.DstPort,
		DomainSource: newSource,
		RoutePath:    fb.RoutePath,
		RouteKind:    fb.RouteKind,
		RouteDetail:  fb.RouteDetail,
		BytesUp:      fb.rate.totalTX,
		BytesDown:    fb.rate.totalRX,
		Count:        1,
		FirstSeen:    fb.CreatedAt,
		LastSeen:     at,
	}
	newKey := recordKey(newRec)
	if newKey == oldKey {
		if cur, ok := m.liveAgg[oldKey]; ok {
			cur.DomainSource = newSource
			if fb.RoutePath != "" {
				cur.RoutePath = fb.RoutePath
				cur.RouteKind = fb.RouteKind
				cur.RouteDetail = fb.RouteDetail
			}
		}
		if bucket, ok := m.dirtyDaily[fb.DateKey]; ok {
			if cur, ok := bucket[oldKey]; ok {
				cur.DomainSource = newSource
				if fb.RoutePath != "" {
					cur.RoutePath = fb.RoutePath
					cur.RouteKind = fb.RouteKind
					cur.RouteDetail = fb.RouteDetail
				}
			}
		}
		return
	}

	if oldDomain == "" || sourcePriority(newSource) > sourcePriority(SourceDNSETW) {
		m.decrementAggLocked(m.liveAgg, oldKey, fb.rate.totalTX, fb.rate.totalRX)
		if bucket, ok := m.dirtyDaily[fb.DateKey]; ok {
			m.decrementAggLocked(bucket, oldKey, fb.rate.totalTX, fb.rate.totalRX)
		}
		if oldRM, ok := m.aggRates[oldKey]; ok {
			oldRM.subtractFrom(&fb.rate)
			if _, exists := m.liveAgg[oldKey]; !exists {
				delete(m.aggRates, oldKey)
			}
		}
	}
	if fb.rate.totalTX > 0 || fb.rate.totalRX > 0 {
		newRM := m.aggRates[newKey]
		if newRM == nil {
			newRM = &rateMeter{}
			m.aggRates[newKey] = newRM
		}
		newRM.mergeFrom(&fb.rate)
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
		cur.BytesUp += delta.BytesUp
		cur.BytesDown += delta.BytesDown
		if cur.ProcessPath == "" && delta.ProcessPath != "" {
			cur.ProcessPath = delta.ProcessPath
		}
		if delta.RoutePath != "" && (cur.RoutePath == "" || !delta.LastSeen.Before(cur.LastSeen)) {
			cur.RoutePath = delta.RoutePath
			cur.RouteKind = delta.RouteKind
			cur.RouteDetail = delta.RouteDetail
			if delta.SrcIP != "" {
				cur.SrcIP = delta.SrcIP
			}
		} else if cur.SrcIP == "" && delta.SrcIP != "" {
			cur.SrcIP = delta.SrcIP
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

func (m *Monitor) decrementAggLocked(target map[string]*AggregatedRecord, key string, bytesUp, bytesDown uint64) {
	cur, ok := target[key]
	if !ok {
		return
	}
	if cur.Count <= 1 {
		delete(target, key)
		return
	}
	cur.Count--
	if cur.BytesUp > bytesUp {
		cur.BytesUp -= bytesUp
	} else {
		cur.BytesUp = 0
	}
	if cur.BytesDown > bytesDown {
		cur.BytesDown -= bytesDown
	} else {
		cur.BytesDown = 0
	}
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
			delete(m.flowByEventID, fb.EventID)
			delete(m.flowBind, k)
		}
	}
	nowSec := now.Unix()
	for k, rm := range m.aggRates {
		if nowSec-rm.lastActive > 60 {
			delete(m.aggRates, k)
		} else if _, exists := m.liveAgg[k]; !exists {
			delete(m.aggRates, k)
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
			delete(m.flowByEventID, fb.EventID)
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
				delete(m.aggRates, k)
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
				delete(m.aggRates, aged[i].k)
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
