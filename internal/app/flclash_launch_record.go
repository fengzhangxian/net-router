package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"net-router/internal/storage"
)

const flClashLaunchRecordName = "flclash-launch.json"

// flClashLaunchRecord remembers the instance this program started, so a stuck
// instance of its own can be restarted without touching one the user started.
type flClashLaunchRecord struct {
	Version   int    `json:"version"`
	Path      string `json:"path"`
	PID       uint32 `json:"pid"`
	StartedAt int64  `json:"startedAtUnixNano"`
}

func saveFlClashLaunchRecord(dataRoot, path string, pid uint32) {
	if strings.TrimSpace(dataRoot) == "" || pid == 0 {
		return
	}
	record := flClashLaunchRecord{Version: 1, Path: path, PID: pid, StartedAt: time.Now().UnixNano()}
	raw, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return
	}
	_ = storage.WritePrivateFileAtomic(filepath.Join(dataRoot, flClashLaunchRecordName), raw)
}

func loadFlClashLaunchRecord(dataRoot string) (flClashLaunchRecord, bool) {
	raw, err := os.ReadFile(filepath.Join(dataRoot, flClashLaunchRecordName))
	if err != nil {
		return flClashLaunchRecord{}, false
	}
	var record flClashLaunchRecord
	if json.Unmarshal(raw, &record) != nil || record.Version != 1 || record.PID == 0 {
		return flClashLaunchRecord{}, false
	}
	return record, true
}

func ownedFlClashPID(dataRoot string, pids []uint32) (uint32, bool) {
	record, ok := loadFlClashLaunchRecord(dataRoot)
	if !ok {
		return 0, false
	}
	for _, pid := range pids {
		if pid != record.PID {
			continue
		}
		started, ok := processStartTime(pid)
		if !ok {
			continue
		}
		if started.UnixNano() >= record.StartedAt-int64(5*time.Second) &&
			started.UnixNano() <= record.StartedAt+int64(time.Minute) {
			return pid, true
		}
	}
	return 0, false
}

func joinProcessIDs(pids []uint32) string {
	values := make([]string, 0, len(pids))
	for _, pid := range pids {
		values = append(values, strconv.FormatUint(uint64(pid), 10))
	}
	return strings.Join(values, "、")
}
