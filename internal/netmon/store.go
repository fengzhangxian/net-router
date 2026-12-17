package netmon

import (
	"encoding/json"
	"errors"
	"net-router/internal/storage"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	dailyFileVersion = 1
	maxDailyRecords  = 10000
	dateLayout       = "2006-01-02"
)

type dailyFile struct {
	Version int                `json:"version"`
	Date    string             `json:"date"`
	Updated time.Time          `json:"updated"`
	Records []AggregatedRecord `json:"records"`
}

type cachedDayFile struct {
	size    int64
	modNano int64
	records []AggregatedRecord
}

// HistoryStore persists daily aggregated network request records and maintains
// an in-memory active-day cache plus mtime-validated per-day read caches so
// periodic flushes and multi-day history queries avoid redundant disk JSON parsing.
type HistoryStore struct {
	mu            sync.Mutex
	Root          string
	cachedDate    string
	cachedSize    int64
	cachedModNano int64
	cachedMap     map[string]AggregatedRecord
	cachedReady   bool
	dayFileCache  map[string]cachedDayFile
}

func NewHistoryStore(root string) *HistoryStore {
	return &HistoryStore{Root: root}
}

func (s *HistoryStore) dayPath(date string) string {
	return filepath.Join(s.Root, date+".json")
}

func recordKey(r AggregatedRecord) string {
	var b strings.Builder
	b.Grow(len(r.Process) + len(r.Protocol) + len(r.Domain) + len(r.DstIP) + 10)
	writeLowerASCII(&b, r.Process)
	b.WriteByte('|')
	b.WriteString(r.Protocol)
	b.WriteByte('|')
	writeLowerASCII(&b, r.Domain)
	b.WriteByte('|')
	b.WriteString(r.DstIP)
	b.WriteByte('|')
	var pbuf [5]byte
	n := appendUint16(pbuf[:], r.DstPort)
	b.Write(pbuf[:n])
	return b.String()
}

func writeLowerASCII(b *strings.Builder, s string) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
}

func uint16String(v uint16) string {
	var buf [5]byte
	n := appendUint16(buf[:], v)
	return string(buf[:n])
}

func (s *HistoryStore) ensureDayCacheLocked(date string) map[string]AggregatedRecord {
	path := s.dayPath(date)
	info, statErr := os.Stat(path)
	if s.cachedReady && s.cachedDate == date && s.cachedMap != nil {
		if statErr == nil && info.Size() == s.cachedSize && info.ModTime().UnixNano() == s.cachedModNano {
			return s.cachedMap
		}
		if errors.Is(statErr, os.ErrNotExist) && s.cachedSize < 0 {
			return s.cachedMap
		}
	}
	existing, err := s.readDayLocked(date)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		existing = nil
	}
	m := make(map[string]AggregatedRecord, len(existing)+64)
	for _, r := range existing {
		m[recordKey(r)] = r
	}
	s.cachedDate = date
	s.cachedMap = m
	if statErr == nil && err == nil {
		s.cachedSize = info.Size()
		s.cachedModNano = info.ModTime().UnixNano()
		s.cachedReady = true
	} else if errors.Is(statErr, os.ErrNotExist) && errors.Is(err, os.ErrNotExist) {
		s.cachedSize = -1
		s.cachedModNano = 0
		s.cachedReady = true
	} else {
		s.cachedReady = false
	}
	return m
}

// MergeDay merges delta records into the stored file for date (YYYY-MM-DD).
func (s *HistoryStore) MergeDay(date string, delta []AggregatedRecord) error {
	if s == nil || strings.TrimSpace(s.Root) == "" || len(delta) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	base := s.ensureDayCacheLocked(date)
	// Work on a copy so a failed disk write never leaves unpersisted counts in
	// s.cachedMap (preventing ghost records and double-counting on retry).
	merged := make(map[string]AggregatedRecord, len(base)+len(delta))
	for k, v := range base {
		merged[k] = v
	}
	for _, d := range delta {
		k := recordKey(d)
		if cur, ok := merged[k]; ok {
			cur.Count += d.Count
			cur.BytesUp += d.BytesUp
			cur.BytesDown += d.BytesDown
			if cur.ProcessPath == "" && d.ProcessPath != "" {
				cur.ProcessPath = d.ProcessPath
			}
			if d.RoutePath != "" && (cur.RoutePath == "" || !d.LastSeen.Before(cur.LastSeen)) {
				cur.RoutePath = d.RoutePath
				cur.RouteKind = d.RouteKind
				cur.RouteDetail = d.RouteDetail
				if d.SrcIP != "" {
					cur.SrcIP = d.SrcIP
				}
			} else if cur.SrcIP == "" && d.SrcIP != "" {
				cur.SrcIP = d.SrcIP
			}
			if sourcePriority(d.DomainSource) > sourcePriority(cur.DomainSource) {
				cur.DomainSource = d.DomainSource
			}
			if !d.FirstSeen.IsZero() && (cur.FirstSeen.IsZero() || d.FirstSeen.Before(cur.FirstSeen)) {
				cur.FirstSeen = d.FirstSeen
			}
			if d.LastSeen.After(cur.LastSeen) {
				cur.LastSeen = d.LastSeen
			}
			merged[k] = cur
		} else {
			if d.Count <= 0 {
				d.Count = 1
			}
			merged[k] = d
		}
	}

	list := make([]AggregatedRecord, 0, len(merged))
	for _, r := range merged {
		list = append(list, r)
	}
	list = consolidateEmptyDomainRecords(list)
	slices.SortFunc(list, compareAggRecords)
	if len(list) > maxDailyRecords {
		list = list[:maxDailyRecords]
	}

	payload := dailyFile{
		Version: dailyFileVersion,
		Date:    date,
		Updated: time.Now(),
		Records: list,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	// Use WritePrivateFileFast (atomic rename without double FlushFileBuffers)
	// for periodic telemetry snapshots to avoid SSD fsync stalls.
	path := s.dayPath(date)
	if err := storage.WritePrivateFileFast(path, raw); err != nil {
		return err
	}

	nextMap := merged
	if len(list) != len(merged) {
		nextMap = make(map[string]AggregatedRecord, len(list)+16)
		for _, r := range list {
			nextMap[recordKey(r)] = r
		}
	}

	if info, statErr := os.Stat(path); statErr == nil {
		sz := info.Size()
		mod := info.ModTime().UnixNano()
		s.cachedDate = date
		s.cachedSize = sz
		s.cachedModNano = mod
		s.cachedMap = nextMap
		s.cachedReady = true
		if s.dayFileCache == nil {
			s.dayFileCache = make(map[string]cachedDayFile, 8)
		}
		s.dayFileCache[date] = cachedDayFile{
			size:    sz,
			modNano: mod,
			records: list,
		}
	} else {
		s.cachedReady = false
		s.cachedMap = nil
		delete(s.dayFileCache, date)
	}
	return nil
}

func (s *HistoryStore) readDayLocked(date string) ([]AggregatedRecord, error) {
	raw, err := os.ReadFile(s.dayPath(date))
	if err != nil {
		return nil, err
	}
	var df dailyFile
	if err := json.Unmarshal(raw, &df); err != nil {
		return nil, err
	}
	return df.Records, nil
}

// Prune removes daily history files strictly older than retentionDays (relative
// to now's local calendar day).
func (s *HistoryStore) Prune(now time.Time, retentionDays int) error {
	if s == nil || strings.TrimSpace(s.Root) == "" {
		return nil
	}
	if retentionDays < MinRetentionDays {
		retentionDays = DefaultRetentionDays
	}
	cutoff := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location()).
		AddDate(0, 0, -(retentionDays - 1))

	s.mu.Lock()
	defer s.mu.Unlock()

	entries, err := os.ReadDir(s.Root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		stem := strings.TrimSuffix(entry.Name(), ".json")
		day, parseErr := time.ParseInLocation(dateLayout, stem, now.Location())
		if parseErr != nil {
			continue
		}
		if day.Before(cutoff) {
			_ = os.Remove(filepath.Join(s.Root, entry.Name()))
			if s.cachedDate == stem {
				s.cachedReady = false
				s.cachedMap = nil
			}
			delete(s.dayFileCache, stem)
		}
	}
	return nil
}

// Load merges persisted records across the last `days` calendar days (including
// today) and applies filter. If days <= 0, loads all available history files.
func (s *HistoryStore) Load(now time.Time, days int, filter Filter) (HistorySnapshot, error) {
	snap := HistorySnapshot{Days: days}
	if s == nil || strings.TrimSpace(s.Root) == "" {
		return snap, nil
	}

	s.mu.Lock()
	entries, err := os.ReadDir(s.Root)
	if errors.Is(err, os.ErrNotExist) {
		s.mu.Unlock()
		return snap, nil
	}
	if err != nil {
		s.mu.Unlock()
		return snap, err
	}

	var cutoff time.Time
	if days > 0 {
		cutoff = time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location()).
			AddDate(0, 0, -(days - 1))
	}

	type dayFileMeta struct {
		date    string
		size    int64
		modNano int64
		hasInfo bool
	}
	var metas []dayFileMeta
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		stem := strings.TrimSuffix(entry.Name(), ".json")
		day, parseErr := time.ParseInLocation(dateLayout, stem, now.Location())
		if parseErr != nil {
			continue
		}
		if !cutoff.IsZero() && day.Before(cutoff) {
			continue
		}
		meta := dayFileMeta{date: stem}
		if info, infoErr := entry.Info(); infoErr == nil {
			meta.size = info.Size()
			meta.modNano = info.ModTime().UnixNano()
			meta.hasInfo = true
		}
		metas = append(metas, meta)
	}
	slices.SortFunc(metas, func(a, b dayFileMeta) int {
		return strings.Compare(b.date, a.date)
	})
	dates := make([]string, len(metas))
	for i, m := range metas {
		dates[i] = m.date
	}
	snap.Dates = dates

	merged := make(map[string]AggregatedRecord, 256)
	mergeOne := func(r AggregatedRecord) {
		k := recordKey(r)
		if cur, ok := merged[k]; ok {
			cur.Count += r.Count
			cur.BytesUp += r.BytesUp
			cur.BytesDown += r.BytesDown
			if cur.ProcessPath == "" && r.ProcessPath != "" {
				cur.ProcessPath = r.ProcessPath
			}
			if r.RoutePath != "" && (cur.RoutePath == "" || !r.LastSeen.Before(cur.LastSeen)) {
				cur.RoutePath = r.RoutePath
				cur.RouteKind = r.RouteKind
				cur.RouteDetail = r.RouteDetail
				if r.SrcIP != "" {
					cur.SrcIP = r.SrcIP
				}
			} else if cur.SrcIP == "" && r.SrcIP != "" {
				cur.SrcIP = r.SrcIP
			}
			if sourcePriority(r.DomainSource) > sourcePriority(cur.DomainSource) {
				cur.DomainSource = r.DomainSource
			}
			if !r.FirstSeen.IsZero() && (cur.FirstSeen.IsZero() || r.FirstSeen.Before(cur.FirstSeen)) {
				cur.FirstSeen = r.FirstSeen
			}
			if r.LastSeen.After(cur.LastSeen) {
				cur.LastSeen = r.LastSeen
			}
			merged[k] = cur
		} else {
			merged[k] = r
		}
	}

	for _, meta := range metas {
		date := meta.date
		if meta.hasInfo && s.cachedReady && s.cachedDate == date && s.cachedMap != nil &&
			s.cachedSize == meta.size && s.cachedModNano == meta.modNano {
			for _, r := range s.cachedMap {
				mergeOne(r)
			}
			continue
		}
		if meta.hasInfo && s.dayFileCache != nil {
			if cached, ok := s.dayFileCache[date]; ok && cached.size == meta.size && cached.modNano == meta.modNano {
				for _, r := range cached.records {
					mergeOne(r)
				}
				continue
			}
		}
		recs, readErr := s.readDayLocked(date)
		if readErr != nil {
			continue
		}
		if meta.hasInfo {
			if s.dayFileCache == nil {
				s.dayFileCache = make(map[string]cachedDayFile, 8)
			}
			s.dayFileCache[date] = cachedDayFile{
				size:    meta.size,
				modNano: meta.modNano,
				records: recs,
			}
		}
		for _, r := range recs {
			mergeOne(r)
		}
	}
	s.mu.Unlock()

	allRecords := make([]AggregatedRecord, 0, len(merged))
	for _, r := range merged {
		allRecords = append(allRecords, r)
	}
	allRecords = consolidateEmptyDomainRecords(allRecords)

	cf := compileFilter(filter)
	records := make([]AggregatedRecord, 0, len(allRecords))
	for _, r := range allRecords {
		if cf.matches(r.Process, r.ProcessPath, r.Protocol, r.Domain, r.DstIP, r.RoutePath, r.DstPort) {
			records = append(records, r)
		}
	}
	slices.SortFunc(records, compareAggRecords)
	snap.Records = records
	snap.Programs = buildProgramSummaries(records)
	return snap, nil
}

// Clear removes all daily history files under Root and resets the in-memory cache.
func (s *HistoryStore) Clear() error {
	if s == nil || strings.TrimSpace(s.Root) == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	s.cachedReady = false
	s.cachedDate = ""
	s.cachedMap = nil
	s.dayFileCache = nil

	entries, err := os.ReadDir(s.Root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		stem := strings.TrimSuffix(entry.Name(), ".json")
		if _, parseErr := time.Parse(dateLayout, stem); parseErr == nil {
			_ = os.Remove(filepath.Join(s.Root, entry.Name()))
		}
	}
	return nil
}
