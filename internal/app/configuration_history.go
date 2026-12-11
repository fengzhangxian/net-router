package app

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"net-router/internal/storage"
)

// History deliberately excludes proxy-routes.json and all network recovery journals.
var configurationHistoryFiles = []string{appSettingsFileName, schemeFileName, routeRulesFileName, routingPolicyFileName}

const ConfigurationHistoryNotice = "仅恢复已保存的配置，不恢复旧网络、路由或保护状态；缺失的配置文件保持当前值。恢复后请检查当前网卡并显式应用。"

var ErrConfigurationHistoryBusy = errors.New("配置恢复正在进行")
var ErrConfigurationHistoryStale = errors.New("配置或历史快照已变化，请重新预览并确认")

// ConfigurationHistory owns a bounded automatic history and an in-memory UI list.
// Create ONE instance per App using its existing networkRunner. retention is a
// required caller-supplied policy, not a silently hardcoded business default.
// All external configuration writers must use the same runner.
type ConfigurationHistory struct {
	root   string
	runner interface {
		Do(string, func() error) error
	}
	retention int
	mu        sync.RWMutex
	cached    []ConfigurationHistoryEntry
	restoring atomic.Bool
}

type ConfigurationHistoryEntry struct {
	ID        string
	CreatedAt time.Time
	Files     int
	Bytes     int64
}

type ConfigurationHistoryChange struct {
	Section string
	Action  string // 新增 / 替换 / 未变化 / 保留当前值
}

type ConfigurationHistoryPreview struct {
	ID            string
	Notice        string
	Changes       []ConfigurationHistoryChange
	owner         *ConfigurationHistory
	id            string
	currentDigest string
	archiveDigest string
}

func NewConfigurationHistory(root string, runner interface {
	Do(string, func() error) error
}, retention int) (*ConfigurationHistory, error) {
	if runner == nil || retention < 1 || retention > 1000 {
		return nil, errors.New("配置历史需要串行执行器及 1–1000 的保留数量")
	}
	return &ConfigurationHistory{root: root, runner: runner, retention: retention}, nil
}

// CachedList performs no disk I/O; safe to call while rendering.
func (h *ConfigurationHistory) CachedList() []ConfigurationHistoryEntry {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return append([]ConfigurationHistoryEntry(nil), h.cached...)
}

// Refresh is intended for page entry / explicit refresh, from a worker goroutine.
func (h *ConfigurationHistory) Refresh() error {
	return h.runner.Do("刷新配置历史", h.refreshLocked)
}

func (h *ConfigurationHistory) directory() string {
	return filepath.Join(h.root, "configuration-history")
}

func (h *ConfigurationHistory) entries() ([]os.DirEntry, error) {
	entries, err := os.ReadDir(h.directory())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	result := make([]os.DirEntry, 0, len(entries))
	for _, entry := range entries {
		if entry.Type().IsRegular() && strings.HasPrefix(entry.Name(), "auto-") && strings.HasSuffix(entry.Name(), ".zip") {
			result = append(result, entry)
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name() > result[j].Name() })
	return result, nil
}

func (h *ConfigurationHistory) refreshLocked() error {
	entries, err := h.entries()
	if err != nil {
		return err
	}
	result := make([]ConfigurationHistoryEntry, 0, len(entries))
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			return err
		}
		files, err := h.read(entry.Name())
		if err != nil {
			continue
		} // corrupt snapshots cannot be selected
		result = append(result, ConfigurationHistoryEntry{ID: entry.Name(), CreatedAt: info.ModTime(), Files: len(files), Bytes: info.Size()})
	}
	h.mu.Lock()
	h.cached = result
	h.mu.Unlock()
	return nil
}

func (h *ConfigurationHistory) SaveBeforeApply() (string, error) {
	var id string
	err := h.runner.Do("保存应用前配置历史", func() error { var err error; id, err = h.SaveBeforeApplyLocked(); return err })
	return id, err
}

// SaveBeforeApplyLocked MUST run inside networkRunner.Do, immediately BEFORE
// saving new configuration or applying it. Do not call SaveBeforeApply there
// (the runner is not reentrant). Abort application if this returns an error.
// An empty installation needs no snapshot and returns an empty ID.
func (h *ConfigurationHistory) SaveBeforeApplyLocked() (string, error) {
	raw, err := createConfigurationBundleForFiles(h.root, configurationHistoryFiles)
	if errors.Is(err, errNoConfigurationToBackup) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if err = os.MkdirAll(h.directory(), 0700); err != nil {
		return "", err
	}
	// Validate before publishing so automatic snapshots are actually restorable.
	temp, err := os.CreateTemp(h.directory(), ".pending-*")
	if err != nil {
		return "", err
	}
	path := temp.Name()
	temp.Close()
	defer os.Remove(path)
	if err = storage.WritePrivateFileFast(path, raw); err != nil {
		return "", err
	}
	files, err := readConfigurationBundle(h.root, path)
	if err != nil {
		return "", errors.New("当前配置校验失败，未保存历史")
	}
	id := "auto-" + time.Now().UTC().Format("20060102T150405.000000000") + "-" + filepath.Base(path)[len(".pending-"):] + ".zip"
	finalPath := filepath.Join(h.directory(), id)
	if err = os.Rename(path, finalPath); err != nil {
		return "", err
	}
	entries, err := h.entries()
	if err != nil {
		return id, err
	}
	keptNames := make(map[string]bool, h.retention)
	for i, entry := range entries {
		if i < h.retention {
			keptNames[entry.Name()] = true
			continue
		}
		if err = os.Remove(filepath.Join(h.directory(), entry.Name())); err != nil {
			return id, errors.New("清理旧配置历史失败，已中止应用")
		}
	}
	// Incrementally update cached metadata instead of opening and unzipping
	// every historical snapshot archive on disk on every apply.
	newEntry := ConfigurationHistoryEntry{ID: id, CreatedAt: time.Now(), Files: len(files), Bytes: int64(len(raw))}
	if info, statErr := os.Stat(finalPath); statErr == nil {
		newEntry.CreatedAt = info.ModTime()
		newEntry.Bytes = info.Size()
	}
	h.mu.Lock()
	if len(h.cached) == 0 && len(keptNames) > 1 {
		h.mu.Unlock()
		return id, h.refreshLocked()
	}
	updated := make([]ConfigurationHistoryEntry, 0, min(len(h.cached)+1, h.retention))
	if keptNames[id] {
		updated = append(updated, newEntry)
	}
	for _, existing := range h.cached {
		if existing.ID == id || !keptNames[existing.ID] {
			continue
		}
		updated = append(updated, existing)
	}
	sort.Slice(updated, func(i, j int) bool { return updated[i].ID > updated[j].ID })
	h.cached = updated
	h.mu.Unlock()
	return id, nil
}

func (h *ConfigurationHistory) read(id string) (map[string][]byte, error) {
	if filepath.Base(id) != id || strings.ContainsAny(id, "\\/:") || !strings.HasPrefix(id, "auto-") || !strings.HasSuffix(id, ".zip") {
		return nil, errors.New("无效的配置历史编号")
	}
	path := filepath.Join(h.directory(), id)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("配置历史不存在或不是普通文件")
	}
	files, err := readConfigurationBundle(h.root, path)
	if err != nil {
		return nil, errors.New("配置历史损坏或无法读取")
	}
	for name := range files {
		if name == proxyRoutesFileName {
			return nil, errors.New("配置历史包含网络运行状态，不能恢复")
		}
	}
	return files, nil
}

func historyDigest(files map[string][]byte) string {
	raw, _ := json.Marshal(files) // map keys are sorted; nil and empty bytes remain distinct
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (h *ConfigurationHistory) current() (map[string][]byte, error) {
	files := make(map[string][]byte)
	for _, name := range configurationHistoryFiles {
		raw, err := os.ReadFile(filepath.Join(h.root, name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, errors.New("无法读取当前配置")
		}
		files[name] = raw
	}
	return files, nil
}

func (h *ConfigurationHistory) Preview(id string) (ConfigurationHistoryPreview, error) {
	var preview ConfigurationHistoryPreview
	err := h.runner.Do("预览配置恢复", func() error {
		files, err := h.read(id)
		if err != nil {
			return err
		}
		current, err := h.current()
		if err != nil {
			return err
		}
		preview = ConfigurationHistoryPreview{ID: id, Notice: ConfigurationHistoryNotice, owner: h, id: id, currentDigest: historyDigest(current), archiveDigest: historyDigest(files)}
		labels := []string{"应用设置", "网卡方案", "访问规则", "程序与域名分流"}
		for i, name := range configurationHistoryFiles {
			action := "替换"
			body, exists := files[name]
			old, present := current[name]
			switch {
			case !exists:
				action = "保留当前值"
			case !present:
				action = "新增"
			case string(body) == string(old):
				action = "未变化"
			}
			preview.Changes = append(preview.Changes, ConfigurationHistoryChange{Section: labels[i], Action: action})
		}
		return nil
	})
	return preview, err
}

// Restore accepts only a preview produced by this instance. It never invokes
// network apply/synchronization, nor restores a historical network snapshot.
// Confirmation belongs to UI. Run from a worker; refresh UI stores after success.
func (h *ConfigurationHistory) Restore(preview ConfigurationHistoryPreview) (string, error) {
	if !h.restoring.CompareAndSwap(false, true) {
		return "", ErrConfigurationHistoryBusy
	}
	defer h.restoring.Store(false)
	var safety string
	err := h.runner.Do("恢复历史配置", func() error {
		if preview.owner != h || preview.id == "" {
			return ErrConfigurationHistoryStale
		}
		files, err := h.read(preview.id)
		if err != nil {
			return err
		}
		current, err := h.current()
		if err != nil {
			return err
		}
		if historyDigest(files) != preview.archiveDigest || historyDigest(current) != preview.currentDigest {
			return ErrConfigurationHistoryStale
		}
		safety, err = restoreConfigurationFiles(h.root, files)
		if err != nil {
			return errors.New("配置恢复失败；请检查恢复前安全备份")
		}
		return nil
	})
	return safety, err
}
