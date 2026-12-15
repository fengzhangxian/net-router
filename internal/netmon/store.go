package netmon

import (
	"encoding/json"
	"errors"
	"net-router/internal/storage"
	"os"
	"path/filepath"
	"sort"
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

// HistoryStore persists daily aggregated network request records atomically and
// enforces retention pruning.
type HistoryStore struct {
	mu   sync.Mutex
	Root string
}

func NewHistoryStore(root string) *HistoryStore {
	return &HistoryStore{Root: root}
}

func (s *HistoryStore) dayPath(date string) string {
	return filepath.Join(s.Root, date+".json")
}

func recordKey(r AggregatedRecord) string {
	return strings.ToLower(r.Process) + "|" + r.Protocol + "|" + strings.ToLower(r.Domain) + "|" + r.DstIP + "|" + uint16String(r.DstPort)
}

func uint16String(v uint16) string {
	if v == 0 {
		return "0"
	}
	var buf [5]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}

// MergeDay merges delta records into the stored file for date (YYYY-MM-DD).
func (s *HistoryStore) MergeDay(date string, delta []AggregatedRecord) error {
	if s == nil || strings.TrimSpace(s.Root) == "" || len(delta) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	existing, err := s.readDayLocked(date)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		// Start fresh if a day file is damaged instead of blocking future writes.
		existing = nil
	}
	merged := make(map[string]AggregatedRecord, len(existing)+len(delta))
	for _, r := range existing {
		merged[recordKey(r)] = r
	}
	for _, d := range delta {
		k := recordKey(d)
		if cur, ok := merged[k]; ok {
			cur.Count += d.Count
			if cur.ProcessPath == "" && d.ProcessPath != "" {
				cur.ProcessPath = d.ProcessPath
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
			merged[k] = d
		}
	}

	list := make([]AggregatedRecord, 0, len(merged))
	for _, r := range merged {
		list = append(list, r)
	}
	list = consolidateEmptyDomainRecords(list)
	sort.Slice(list, func(i, j int) bool {
		if !list[i].LastSeen.Equal(list[j].LastSeen) {
			return list[i].LastSeen.After(list[j].LastSeen)
		}
		return list[i].Count > list[j].Count
	})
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
	return storage.WritePrivateFileAtomic(s.dayPath(date), raw)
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

	var dates []string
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
		dates = append(dates, stem)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(dates)))
	snap.Dates = dates

	merged := make(map[string]AggregatedRecord, 256)
	for _, date := range dates {
		recs, readErr := s.readDayLocked(date)
		if readErr != nil {
			continue
		}
		for _, r := range recs {
			k := recordKey(r)
			if cur, ok := merged[k]; ok {
				cur.Count += r.Count
				if cur.ProcessPath == "" && r.ProcessPath != "" {
					cur.ProcessPath = r.ProcessPath
				}
				if sourcePriority(dSourceOr(r.DomainSource)) > sourcePriority(cur.DomainSource) {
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
	}
	s.mu.Unlock()

	allRecords := make([]AggregatedRecord, 0, len(merged))
	for _, r := range merged {
		allRecords = append(allRecords, r)
	}
	allRecords = consolidateEmptyDomainRecords(allRecords)
	records := make([]AggregatedRecord, 0, len(allRecords))
	for _, r := range allRecords {
		if matchesFilter(r.Process, r.ProcessPath, r.Protocol, r.Domain, r.DstIP, r.DstPort, filter) {
			records = append(records, r)
		}
	}
	sort.Slice(records, func(i, j int) bool {
		if !records[i].LastSeen.Equal(records[j].LastSeen) {
			return records[i].LastSeen.After(records[j].LastSeen)
		}
		if records[i].Count != records[j].Count {
			return records[i].Count > records[j].Count
		}
		return records[i].Process < records[j].Process
	})
	snap.Records = records
	snap.Programs = buildProgramSummaries(records)
	return snap, nil
}

func dSourceOr(s string) string { return s }

// Clear removes all daily history files under Root.
func (s *HistoryStore) Clear() error {
	if s == nil || strings.TrimSpace(s.Root) == "" {
		return nil
	}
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
		if _, parseErr := time.Parse(dateLayout, stem); parseErr == nil {
			_ = os.Remove(filepath.Join(s.Root, entry.Name()))
		}
	}
	return nil
}
