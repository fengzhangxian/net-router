package app

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
	"net-router/internal/storage"
)

const subscriptionPreviousFileName = "subscription-previous.yaml"
const subscriptionPreviousIdentityFileName = "subscription-previous.sha256"
const subscriptionPinFileName = "subscription-pinned.sha256"

var subscriptionCacheMu sync.Mutex

// inspectedSubscription carries one round of source downloads from the
// scheduled pre-check to the apply that follows, so a single cycle does not
// download the same documents twice. It stays in memory: a process that stops
// between the probe and the apply loses only the snapshot and fetches again on
// the next cycle, and no stale file can be applied.
type inspectedSubscription struct {
	dataRoot  string
	identity  string
	merged    []byte
	usedCache bool
	sources   int
	errs      []error
	at        time.Time
}

// inspectedSubscriptionTTL bounds how long a pre-checked profile may be
// applied. A later apply must observe the sources again instead of replaying
// an old snapshot.
const inspectedSubscriptionTTL = 2 * time.Minute

var inspectedSubscriptionSlot = struct {
	sync.Mutex
	pending *inspectedSubscription
}{}

func stageInspectedSubscription(snapshot inspectedSubscription) {
	inspectedSubscriptionSlot.Lock()
	defer inspectedSubscriptionSlot.Unlock()
	inspectedSubscriptionSlot.pending = &snapshot
}

func clearInspectedSubscription() {
	inspectedSubscriptionSlot.Lock()
	defer inspectedSubscriptionSlot.Unlock()
	inspectedSubscriptionSlot.pending = nil
}

// takeInspectedSubscription consumes the staged profile when it belongs to the
// same data root and source identity. A snapshot for another scheme is left in
// place: it is still fresh and may be consumed by the apply it was meant for.
// An expired snapshot is dropped so it can never be applied later.
func takeInspectedSubscription(dataRoot, identity string) *inspectedSubscription {
	return takeInspectedSubscriptionAt(dataRoot, identity, time.Now())
}

func takeInspectedSubscriptionAt(dataRoot, identity string, now time.Time) *inspectedSubscription {
	inspectedSubscriptionSlot.Lock()
	defer inspectedSubscriptionSlot.Unlock()
	pending := inspectedSubscriptionSlot.pending
	if pending == nil {
		return nil
	}
	if now.Sub(pending.at) > inspectedSubscriptionTTL {
		inspectedSubscriptionSlot.pending = nil
		return nil
	}
	if pending.dataRoot != dataRoot || pending.identity != identity {
		return nil
	}
	inspectedSubscriptionSlot.pending = nil
	return pending
}

func normalizeSubscriptionSources(values []SubscriptionSource) []SubscriptionSource {
	out := make([]SubscriptionSource, 0, len(values))
	seen := map[string]bool{}
	for index, value := range values {
		value.URL = strings.TrimSpace(value.URL)
		value.ProfileSource = strings.TrimSpace(value.ProfileSource)
		value.Name = strings.TrimSpace(value.Name)
		if value.URL == "" && value.ProfileSource == "" {
			continue
		}
		identity := subscriptionSourceIdentity(value)
		if seen[identity] {
			continue
		}
		seen[identity] = true
		value.ID = subscriptionSourceID(identity)
		if value.Name == "" {
			value.Name = fmt.Sprintf("订阅 %d", index+1)
		}
		if value.Priority == 0 {
			value.Priority = index + 1
		}
		out = append(out, value)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority < out[j].Priority
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func legacySubscriptionSources(scheme DesktopScheme) []SubscriptionSource {
	sources := []SubscriptionSource{}
	if strings.TrimSpace(scheme.SubscriptionURL) != "" {
		sources = append(sources, SubscriptionSource{ID: "legacy-url", Name: "主订阅", URL: scheme.SubscriptionURL, Enabled: true, Priority: 1})
	}
	if strings.TrimSpace(scheme.ProfileSource) != "" {
		sources = append(sources, SubscriptionSource{ID: "legacy-local", Name: "本地 YAML", ProfileSource: scheme.ProfileSource, Enabled: strings.TrimSpace(scheme.SubscriptionURL) == "", Priority: 2})
	}
	return normalizeSubscriptionSources(sources)
}

func primarySubscriptionSource(sources []SubscriptionSource) *SubscriptionSource {
	for index := range sources {
		if sources[index].Enabled {
			return &sources[index]
		}
	}
	return nil
}

// schemeSubscriptionSources 返回方案中的订阅源，未配置时回退到 0.3.x 的
// 单订阅字段；enabledOnly 为 true 时只保留已启用的源。
func schemeSubscriptionSources(scheme DesktopScheme, enabledOnly bool) []SubscriptionSource {
	sources := normalizeSubscriptionSources(scheme.Subscriptions)
	if len(sources) == 0 {
		sources = legacySubscriptionSources(scheme)
	}
	if !enabledOnly {
		return sources
	}
	out := make([]SubscriptionSource, 0, len(sources))
	for _, source := range sources {
		if source.Enabled {
			out = append(out, source)
		}
	}
	return out
}

func subscriptionSourceIdentity(source SubscriptionSource) string {
	if source.URL != "" {
		return "url:" + source.URL
	}
	return "file:" + source.ProfileSource
}

func subscriptionSourceID(identity string) string {
	sum := sha256.Sum256([]byte(identity))
	return hex.EncodeToString(sum[:6])
}

func subscriptionIdentityForScheme(scheme DesktopScheme) string {
	parts := []string{}
	sources := normalizeSubscriptionSources(scheme.Subscriptions)
	if len(sources) == 0 {
		sources = legacySubscriptionSources(scheme)
	}
	for _, source := range sources {
		if source.Enabled {
			parts = append(parts, subscriptionSourceIdentity(source))
		}
	}
	return strings.Join(parts, "\n")
}

func subscriptionCacheMatchesIdentity(dataRoot, identity string) bool {
	raw, err := os.ReadFile(filepath.Join(dataRoot, subscriptionSourceFileName))
	if err != nil {
		return false
	}
	return subscriptionIdentityMatches(raw, identity)
}

// subscriptionIdentityMatches 比较记录的身份哈希。0.3.x 只保存
// sha256(URL)，升级后的记录是 sha256("url:"+URL)；两种形式都视为同一订阅源，
// 否则升级后第一次更新写入的旧身份会让回滚被误判为“订阅源已变更”。
func subscriptionIdentityMatches(stored []byte, identity string) bool {
	value := strings.TrimSpace(string(stored))
	if value == "" {
		return false
	}
	sum := sha256.Sum256([]byte(identity))
	if value == fmt.Sprintf("%x", sum) {
		return true
	}
	if legacy := strings.TrimPrefix(identity, "url:"); legacy != identity && !strings.Contains(legacy, "\n") {
		legacySum := sha256.Sum256([]byte(strings.TrimSpace(legacy)))
		return value == fmt.Sprintf("%x", legacySum)
	}
	return false
}

// subscriptionHasLocalSource reports whether any enabled source is a local
// file. Local files are cheap to read and may change at any time, so the
// merged cache must not hide edits to them.
func subscriptionHasLocalSource(sources []SubscriptionSource) bool {
	for _, source := range sources {
		if source.Enabled && source.URL == "" {
			return true
		}
	}
	return false
}

func prepareSubscription(dataRoot, subscriptionURL, localPath string, forceFetch bool) (SubscriptionResult, error) {
	scheme := DesktopScheme{SubscriptionURL: strings.TrimSpace(subscriptionURL), ProfileSource: strings.TrimSpace(localPath)}
	if scheme.SubscriptionURL != "" {
		scheme.Subscriptions = []SubscriptionSource{{ID: "legacy-url", Name: "主订阅", URL: scheme.SubscriptionURL, Enabled: true, Priority: 1}}
	} else if scheme.ProfileSource != "" {
		scheme.Subscriptions = []SubscriptionSource{{ID: "legacy-local", Name: "本地 YAML", ProfileSource: scheme.ProfileSource, Enabled: true, Priority: 1}}
	}
	return prepareSubscriptions(dataRoot, scheme, forceFetch)
}

func subscriptionPinnedIdentity(dataRoot string) string {
	raw, err := os.ReadFile(filepath.Join(dataRoot, subscriptionPinFileName))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func subscriptionPinnedForScheme(dataRoot string, scheme DesktopScheme) bool {
	pinned := subscriptionPinnedIdentity(dataRoot)
	return pinned != "" && pinned == subscriptionSourceHash(subscriptionIdentityForScheme(scheme))
}

func clearSubscriptionPin(dataRoot string) {
	_ = os.Remove(filepath.Join(dataRoot, subscriptionPinFileName))
}

func prepareSubscriptions(dataRoot string, scheme DesktopScheme, forceFetch bool) (SubscriptionResult, error) {
	subscriptionCacheMu.Lock()
	defer subscriptionCacheMu.Unlock()
	return prepareSubscriptionsLocked(dataRoot, scheme, forceFetch)
}

// inspectSubscriptions downloads and merges the sources for a check or an
// export without touching the applied cache, the rollback slot or the
// rollback pin. Only an apply may change those.
func inspectSubscriptions(dataRoot string, scheme DesktopScheme) (SubscriptionResult, error) {
	subscriptionCacheMu.Lock()
	defer subscriptionCacheMu.Unlock()
	result, _, err := inspectSubscriptionsLocked(dataRoot, scheme, false)
	return result, err
}

// inspectSubscriptionsForApply is the scheduled pre-check. It reports whether
// at least one enabled source returned a fresh document and stages the merged
// profile so the following apply does not download the sources again. A
// partially successful probe still reports a usable profile; err keeps the
// failed sources as warnings for the apply.
func inspectSubscriptionsForApply(dataRoot string, scheme DesktopScheme) (SubscriptionResult, bool, error) {
	subscriptionCacheMu.Lock()
	defer subscriptionCacheMu.Unlock()
	return inspectSubscriptionsLocked(dataRoot, scheme, true)
}

func inspectSubscriptionsLocked(dataRoot string, scheme DesktopScheme, stage bool) (SubscriptionResult, bool, error) {
	enabled := schemeSubscriptionSources(scheme, true)
	if len(enabled) == 0 {
		return SubscriptionResult{}, false, errors.New("请先启用至少一个订阅或本地 YAML")
	}
	if stage {
		// Only the scheduled probe may stage a snapshot; a check or an export
		// must never leave one behind for a later manual apply. Starting from
		// an empty slot also means a probe that fetches nothing drops an older
		// snapshot, so an apply can only use documents this probe observed.
		clearInspectedSubscription()
	}
	docs, errs, usedCache, fresh := loadSubscriptionSources(dataRoot, enabled, true)
	if len(docs) == 0 {
		return SubscriptionResult{}, false, errors.Join(errs...)
	}
	merged, err := mergeSubscriptionDocuments(docs)
	if err != nil {
		return SubscriptionResult{}, false, err
	}
	if !parsableProfileYAML(merged) {
		return SubscriptionResult{}, false, errors.New("合并后的订阅不是有效的 Mihomo / FlClash YAML")
	}
	inspectDir := filepath.Join(dataRoot, "subscription-inspect")
	inspectPath := filepath.Join(inspectDir, "merged.yaml")
	if err = storage.WritePrivateFileFast(inspectPath, merged); err != nil {
		return SubscriptionResult{}, false, err
	}
	diff := SubscriptionDiff{}
	if old, readErr := os.ReadFile(filepath.Join(dataRoot, subscriptionCacheFileName)); readErr == nil && parsableProfileYAML(old) {
		diff = computeSubscriptionDiff(old, merged)
	}
	if stage && fresh > 0 {
		stageInspectedSubscription(inspectedSubscription{
			dataRoot: dataRoot, identity: subscriptionIdentityForScheme(scheme),
			merged: merged, usedCache: usedCache, sources: len(docs), errs: errs, at: time.Now(),
		})
	}
	return SubscriptionResult{
		Path: inspectPath, FromCache: usedCache, UsedCache: usedCache, Sources: len(docs), Diff: diff,
		UpdatedAt: time.Now().Format(time.RFC3339),
	}, fresh > 0, errors.Join(errs...)
}

func prepareSubscriptionsLocked(dataRoot string, scheme DesktopScheme, forceFetch bool) (SubscriptionResult, error) {
	enabled := schemeSubscriptionSources(scheme, true)
	if len(enabled) == 0 {
		return SubscriptionResult{}, errors.New("请先启用至少一个订阅或本地 YAML")
	}
	identity := subscriptionIdentityForScheme(scheme)
	cachePath := filepath.Join(dataRoot, subscriptionCacheFileName)
	if !forceFetch && subscriptionPinnedForScheme(dataRoot, scheme) {
		if raw, err := os.ReadFile(cachePath); err == nil && parsableProfileYAML(raw) {
			info, _ := os.Stat(cachePath)
			updated := ""
			if info != nil {
				updated = info.ModTime().Format(time.RFC3339)
			}
			return SubscriptionResult{Path: cachePath, FromCache: true, UsedCache: true, Sources: len(enabled), UpdatedAt: updated}, nil
		}
	}
	// The scheduled probe already downloaded and merged this identity. Commit
	// its snapshot instead of fetching every source a second time; failed
	// sources stay warnings so a partial success can still be applied.
	if staged := takeInspectedSubscription(dataRoot, identity); staged != nil {
		diff, err := commitMergedSubscription(dataRoot, staged.merged, identity, forceFetch)
		if err != nil {
			return SubscriptionResult{}, err
		}
		return SubscriptionResult{
			Path: cachePath, FromCache: false, UsedCache: staged.usedCache, Sources: staged.sources, Diff: diff,
			UpdatedAt: time.Now().Format(time.RFC3339),
		}, errors.Join(staged.errs...)
	}
	if !forceFetch && !subscriptionHasLocalSource(enabled) {
		if raw, err := os.ReadFile(cachePath); err == nil && parsableProfileYAML(raw) && subscriptionCacheMatchesIdentity(dataRoot, identity) {
			info, _ := os.Stat(cachePath)
			if info != nil && time.Since(info.ModTime()) < subscriptionCacheTTL {
				return SubscriptionResult{Path: cachePath, FromCache: true, UsedCache: true, Sources: len(enabled), UpdatedAt: info.ModTime().Format(time.RFC3339)}, nil
			}
		}
	}
	docs, errs, usedCache, _ := loadSubscriptionSources(dataRoot, enabled, forceFetch)
	if len(docs) == 0 {
		if raw, err := os.ReadFile(cachePath); err == nil && parsableProfileYAML(raw) && subscriptionCacheMatchesIdentity(dataRoot, identity) {
			info, _ := os.Stat(cachePath)
			updated := ""
			if info != nil {
				updated = info.ModTime().Format(time.RFC3339)
			}
			return SubscriptionResult{Path: cachePath, FromCache: true, UsedCache: true, Sources: len(enabled), UpdatedAt: updated}, errors.Join(errs...)
		}
		return SubscriptionResult{}, errors.Join(errs...)
	}
	merged, err := mergeSubscriptionDocuments(docs)
	if err != nil {
		return SubscriptionResult{}, err
	}
	if !parsableProfileYAML(merged) {
		return SubscriptionResult{}, errors.New("合并后的订阅不是有效的 Mihomo / FlClash YAML")
	}
	diff, err := commitMergedSubscription(dataRoot, merged, identity, forceFetch)
	if err != nil {
		return SubscriptionResult{}, err
	}
	result := SubscriptionResult{
		Path: cachePath, FromCache: usedCache, UsedCache: usedCache, Sources: len(docs), Diff: diff,
		UpdatedAt: time.Now().Format(time.RFC3339),
	}
	return result, errors.Join(errs...)
}

// commitMergedSubscription moves a merged profile into the applied cache and
// keeps the replaced profile and its identity for rollback. The identity file
// is cleared first, so an interrupted write can never pair a stale identity
// with new content.
func commitMergedSubscription(dataRoot string, merged []byte, identity string, forceFetch bool) (SubscriptionDiff, error) {
	cachePath := filepath.Join(dataRoot, subscriptionCacheFileName)
	old, _ := os.ReadFile(cachePath)
	diff := SubscriptionDiff{}
	if len(bytes.TrimSpace(old)) > 0 && parsableProfileYAML(old) {
		diff = computeSubscriptionDiff(old, merged)
		if !bytes.Equal(old, merged) {
			oldIdentity, readErr := os.ReadFile(filepath.Join(dataRoot, subscriptionSourceFileName))
			if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
				return SubscriptionDiff{}, readErr
			}
			if err := storage.WritePrivateFileAtomic(filepath.Join(dataRoot, subscriptionPreviousIdentityFileName), nil); err != nil {
				return SubscriptionDiff{}, err
			}
			if readErr == nil && len(bytes.TrimSpace(oldIdentity)) > 0 {
				if err := storage.WritePrivateFileAtomic(filepath.Join(dataRoot, subscriptionPreviousFileName), old); err != nil {
					return SubscriptionDiff{}, err
				}
				if err := storage.WritePrivateFileAtomic(filepath.Join(dataRoot, subscriptionPreviousIdentityFileName), oldIdentity); err != nil {
					return SubscriptionDiff{}, err
				}
			}
		}
	}
	if err := storage.WritePrivateFileAtomic(filepath.Join(dataRoot, subscriptionSourceFileName), nil); err != nil {
		return SubscriptionDiff{}, err
	}
	if err := storage.WritePrivateFileAtomic(cachePath, merged); err != nil {
		return SubscriptionDiff{}, err
	}
	if err := storage.WritePrivateFileAtomic(filepath.Join(dataRoot, subscriptionSourceFileName), []byte(subscriptionSourceHash(identity))); err != nil {
		return SubscriptionDiff{}, err
	}
	if forceFetch {
		clearSubscriptionPin(dataRoot)
	}
	return diff, nil
}

func subscriptionSourceHash(identity string) string {
	sum := sha256.Sum256([]byte(identity))
	return fmt.Sprintf("%x", sum)
}

// loadSubscriptionSources downloads every enabled source in parallel and keeps
// the priority order. Sources are independent, so N unreachable servers cost
// one timeout instead of N while the serial network runner waits. The fresh
// count tells a probe whether any source produced a current document; a set
// that only replays per-source caches must not be applied as an update.
func loadSubscriptionSources(dataRoot string, enabled []SubscriptionSource, forceFetch bool) ([][]byte, []error, bool, int) {
	type loaded struct {
		raw       []byte
		fromCache bool
		err       error
	}
	results := make([]loaded, len(enabled))
	var wg sync.WaitGroup
	for index, source := range enabled {
		wg.Add(1)
		go func(index int, source SubscriptionSource) {
			defer wg.Done()
			raw, fromCache, err := loadSubscriptionSource(dataRoot, source, forceFetch)
			results[index] = loaded{raw: raw, fromCache: fromCache, err: err}
		}(index, source)
	}
	wg.Wait()
	var docs [][]byte
	var errs []error
	usedCache := false
	fresh := 0
	for index, result := range results {
		if result.err != nil {
			errs = append(errs, fmt.Errorf("%s：%w", enabled[index].Name, result.err))
		}
		if len(result.raw) == 0 {
			continue
		}
		usedCache = usedCache || result.fromCache
		if !result.fromCache {
			fresh++
		}
		docs = append(docs, result.raw)
	}
	return docs, errs, usedCache, fresh
}

// subscriptionFetchBackoff keeps background syncs from paying the download
// timeout again right after a source failed (for example while travelling and
// the subscription server is unreachable). A forced fetch from the UI always
// tries the network.
const subscriptionFetchBackoff = 2 * time.Minute

var subscriptionFailures = struct {
	sync.Mutex
	until map[string]time.Time
}{until: map[string]time.Time{}}

func subscriptionFetchAllowed(url string) bool {
	subscriptionFailures.Lock()
	defer subscriptionFailures.Unlock()
	return time.Now().After(subscriptionFailures.until[url])
}

func recordSubscriptionFetch(url string, err error) {
	subscriptionFailures.Lock()
	defer subscriptionFailures.Unlock()
	now := time.Now()
	if err != nil {
		if len(subscriptionFailures.until) >= 128 {
			for k, exp := range subscriptionFailures.until {
				if now.After(exp) {
					delete(subscriptionFailures.until, k)
				}
			}
			if len(subscriptionFailures.until) >= 128 {
				subscriptionFailures.until = make(map[string]time.Time)
			}
		}
		subscriptionFailures.until[url] = now.Add(subscriptionFetchBackoff)
		return
	}
	delete(subscriptionFailures.until, url)
}

func loadSubscriptionSource(dataRoot string, source SubscriptionSource, forceFetch bool) ([]byte, bool, error) {
	if source.URL == "" {
		raw, err := os.ReadFile(source.ProfileSource)
		if err != nil {
			return nil, false, fmt.Errorf("读取本地 YAML 失败：%w", err)
		}
		// Accept a local file saved as UTF-16 or in the system ANSI code page.
		raw = normalizeProfileYAML(raw)
		if !parsableProfileYAML(raw) {
			return nil, false, errors.New("本地文件不是有效的 Mihomo / FlClash YAML")
		}
		return raw, false, nil
	}
	cachePath := filepath.Join(dataRoot, "subscription-"+subscriptionSourceID(subscriptionSourceIdentity(source))+".yaml")
	hashPath := cachePath + ".sha256"
	wantHash := subscriptionSourceHash(subscriptionSourceIdentity(source))
	cachedValid := false
	if raw, err := os.ReadFile(cachePath); err == nil && parsableProfileYAML(raw) {
		if hash, hashErr := os.ReadFile(hashPath); hashErr == nil && strings.TrimSpace(string(hash)) == wantHash {
			cachedValid = true
			if !forceFetch {
				if info, statErr := os.Stat(cachePath); statErr == nil && time.Since(info.ModTime()) < subscriptionCacheTTL {
					return raw, true, nil
				}
			}
		}
	}
	if !forceFetch && cachedValid && !subscriptionFetchAllowed(source.URL) {
		cached, _ := os.ReadFile(cachePath)
		return cached, true, nil
	}
	raw, err := downloadSubscription(source.URL)
	recordSubscriptionFetch(source.URL, err)
	if err != nil {
		if cachedValid {
			cached, _ := os.ReadFile(cachePath)
			return cached, true, err
		}
		return nil, false, err
	}
	if err = storage.WritePrivateFileAtomic(hashPath, nil); err != nil {
		return nil, false, err
	}
	if err = storage.WritePrivateFileAtomic(cachePath, raw); err != nil {
		return nil, false, err
	}
	if err = storage.WritePrivateFileAtomic(hashPath, []byte(wantHash)); err != nil {
		return nil, false, err
	}
	return raw, false, nil
}

func mergeSubscriptionDocuments(docs [][]byte) ([]byte, error) {
	if len(docs) == 0 {
		return nil, errors.New("没有可合并的订阅")
	}
	base, err := decodeSubscriptionDocument(docs[0])
	if err != nil {
		return nil, err
	}
	for _, raw := range docs[1:] {
		next, decodeErr := decodeSubscriptionDocument(raw)
		if decodeErr != nil {
			return nil, decodeErr
		}
		mergeSubscriptionRoot(base, next)
	}
	var out bytes.Buffer
	encoder := yaml.NewEncoder(&out)
	encoder.SetIndent(2)
	if err = encoder.Encode(base); err != nil {
		return nil, err
	}
	if err = encoder.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func decodeSubscriptionDocument(raw []byte) (*yaml.Node, error) {
	var doc yaml.Node
	if err := yaml.NewDecoder(bytes.NewReader(raw)).Decode(&doc); err != nil || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("订阅 YAML 根节点必须是映射结构")
	}
	return doc.Content[0], nil
}

func mergeSubscriptionRoot(base, next *yaml.Node) {
	for index := 0; index+1 < len(next.Content); index += 2 {
		key, value := next.Content[index].Value, next.Content[index+1]
		if key == "proxies" || key == "proxy-groups" {
			mergeNamedSequence(base, key, value)
			continue
		}
		if key == "proxy-providers" || key == "rule-providers" || key == "sub-rules" {
			mergeMappingKey(base, key, value)
			continue
		}
		if key == "rules" {
			mergeStringSequence(base, key, value)
			continue
		}
		if field(base, key) == nil {
			base.Content = append(base.Content, next.Content[index], value)
		}
	}
}

func mergeNamedSequence(base *yaml.Node, key string, incoming *yaml.Node) {
	if incoming == nil || incoming.Kind != yaml.SequenceNode {
		return
	}
	existing := field(base, key)
	if existing == nil || existing.Kind != yaml.SequenceNode {
		put(base, key, incoming)
		return
	}
	names := map[string]*yaml.Node{}
	for _, item := range existing.Content {
		if name := fieldValue(item, "name"); name != "" {
			names[name] = item
		}
	}
	for _, item := range incoming.Content {
		name := fieldValue(item, "name")
		if previous := names[name]; name != "" && previous != nil {
			if key == "proxy-groups" {
				mergeStringSequence(previous, "proxies", field(item, "proxies"))
				mergeStringSequence(previous, "use", field(item, "use"))
			}
			continue
		}
		if name != "" {
			names[name] = item
		}
		existing.Content = append(existing.Content, item)
	}
}

func mergeMappingKey(base *yaml.Node, key string, incoming *yaml.Node) {
	if incoming == nil || incoming.Kind != yaml.MappingNode {
		return
	}
	existing := field(base, key)
	if existing == nil || existing.Kind != yaml.MappingNode {
		put(base, key, incoming)
		return
	}
	for index := 0; index+1 < len(incoming.Content); index += 2 {
		if field(existing, incoming.Content[index].Value) == nil {
			existing.Content = append(existing.Content, incoming.Content[index], incoming.Content[index+1])
		}
	}
}

func mergeStringSequence(base *yaml.Node, key string, incoming *yaml.Node) {
	if incoming == nil || incoming.Kind != yaml.SequenceNode {
		return
	}
	existing := field(base, key)
	if existing == nil || existing.Kind != yaml.SequenceNode {
		put(base, key, incoming)
		return
	}
	seen := map[string]bool{}
	for _, item := range existing.Content {
		seen[item.Value] = true
	}
	insertAt := len(existing.Content)
	for index, item := range existing.Content {
		if key == "rules" && isCatchAllRule(item.Value) {
			insertAt = index
			break
		}
	}
	added := []*yaml.Node{}
	for _, item := range incoming.Content {
		if seen[item.Value] || (key == "rules" && insertAt < len(existing.Content) && isCatchAllRule(item.Value)) {
			continue
		}
		seen[item.Value] = true
		added = append(added, item)
	}
	if len(added) == 0 {
		return
	}
	existing.Content = append(existing.Content[:insertAt], append(added, existing.Content[insertAt:]...)...)
}

func isCatchAllRule(rule string) bool {
	kind, _, _ := strings.Cut(strings.TrimSpace(rule), ",")
	return strings.EqualFold(kind, "MATCH") || strings.EqualFold(kind, "FINAL")
}

type subscriptionDocIndex struct {
	proxies map[string][32]byte
	groups  map[string][32]byte
	rules   map[string]struct{}
}

func computeSubscriptionDiff(old, next []byte) SubscriptionDiff {
	if bytes.Equal(old, next) {
		return SubscriptionDiff{
			AddedProxies:   []string{},
			RemovedProxies: []string{},
			ChangedProxies: []string{},
			AddedGroups:    []string{},
			RemovedGroups:  []string{},
			ChangedGroups:  []string{},
		}
	}
	oldIdx := indexSubscriptionDocument(old)
	newIdx := indexSubscriptionDocument(next)

	diff := SubscriptionDiff{}
	diff.AddedProxies, diff.RemovedProxies, diff.ChangedProxies = diffSubscriptionFingerprints(oldIdx.proxies, newIdx.proxies)
	diff.AddedGroups, diff.RemovedGroups, diff.ChangedGroups = diffSubscriptionFingerprints(oldIdx.groups, newIdx.groups)

	overlap := 0
	if len(oldIdx.rules) <= len(newIdx.rules) {
		for rule := range oldIdx.rules {
			if _, ok := newIdx.rules[rule]; ok {
				overlap++
			}
		}
	} else {
		for rule := range newIdx.rules {
			if _, ok := oldIdx.rules[rule]; ok {
				overlap++
			}
		}
	}
	diff.AddedRules = len(newIdx.rules) - overlap
	diff.RemovedRules = len(oldIdx.rules) - overlap
	return diff
}

func indexSubscriptionDocument(raw []byte) subscriptionDocIndex {
	idx := subscriptionDocIndex{
		proxies: map[string][32]byte{},
		groups:  map[string][32]byte{},
		rules:   map[string]struct{}{},
	}
	root, err := decodeSubscriptionDocument(raw)
	if err != nil {
		return idx
	}
	hasher := sha256.New()
	if items := sequenceContent(field(root, "proxies")); len(items) > 0 {
		idx.proxies = make(map[string][32]byte, len(items))
		for _, item := range items {
			if name := fieldValue(item, "name"); name != "" {
				idx.proxies[name] = canonicalYAMLNodeHash(hasher, item)
			}
		}
	}
	if items := sequenceContent(field(root, "proxy-groups")); len(items) > 0 {
		idx.groups = make(map[string][32]byte, len(items))
		for _, item := range items {
			if name := fieldValue(item, "name"); name != "" {
				idx.groups[name] = canonicalYAMLNodeHash(hasher, item)
			}
		}
	}
	if items := sequenceContent(field(root, "rules")); len(items) > 0 {
		idx.rules = make(map[string]struct{}, len(items))
		for _, item := range items {
			if item.Value != "" {
				idx.rules[item.Value] = struct{}{}
			}
		}
	}
	return idx
}

const maxYAMLCanonicalInspectNodes = 4096

func isCanonicalYAMLDecimalInt(s string) bool {
	if s == "0" {
		return true
	}
	if len(s) == 0 {
		return false
	}
	i := 0
	if s[0] == '-' {
		i = 1
		if len(s) == 1 {
			return false
		}
	}
	if s[i] < '1' || s[i] > '9' {
		return false
	}
	for i++; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func yamlNodeNeedsFullDecode(node *yaml.Node) bool {
	visited := 0
	return yamlNodeNeedsFullDecodeWalk(node, 0, &visited)
}

func yamlNodeNeedsFullDecodeWalk(node *yaml.Node, depth int, visited *int) bool {
	if node == nil {
		return false
	}
	*visited++
	if depth > 64 || *visited > maxYAMLCanonicalInspectNodes {
		return true
	}
	if node.Kind == yaml.AliasNode || node.Style&yaml.TaggedStyle != 0 {
		return true
	}
	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, child := range node.Content {
			if yamlNodeNeedsFullDecodeWalk(child, depth+1, visited) {
				return true
			}
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			key := node.Content[i]
			if key == nil || key.Kind != yaml.ScalarNode || key.Style&yaml.TaggedStyle != 0 || key.ShortTag() != "!!str" {
				return true
			}
			if yamlNodeNeedsFullDecodeWalk(node.Content[i+1], depth+1, visited) {
				return true
			}
		}
	case yaml.ScalarNode:
		switch node.ShortTag() {
		case "!!str", "!!null", "!!bool":
			return false
		case "!!int":
			return !isCanonicalYAMLDecimalInt(node.Value)
		default:
			return true
		}
	}
	return false
}

func canonicalYAMLNodeHash(h hash.Hash, node *yaml.Node) [32]byte {
	if yamlNodeNeedsFullDecode(node) {
		var value any
		if err := node.Decode(&value); err == nil {
			if encoded, marshalErr := yaml.Marshal(value); marshalErr == nil {
				var normalized yaml.Node
				if unmarshalErr := yaml.Unmarshal(encoded, &normalized); unmarshalErr == nil {
					h.Reset()
					var lenBuf [8]byte
					hashCanonicalYAMLNode(h, &lenBuf, &normalized, 0)
					var sum [32]byte
					h.Sum(sum[:0])
					return sum
				}
				return sha256.Sum256(encoded)
			}
		}
	}
	h.Reset()
	var lenBuf [8]byte
	hashCanonicalYAMLNode(h, &lenBuf, node, 0)
	var sum [32]byte
	h.Sum(sum[:0])
	return sum
}

func hashCanonicalYAMLString(h hash.Hash, lenBuf *[8]byte, s string) {
	binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(s)))
	_, _ = h.Write(lenBuf[:])
	_, _ = h.Write([]byte(s))
}

func hashCanonicalYAMLNode(h hash.Hash, lenBuf *[8]byte, node *yaml.Node, depth int) {
	if node == nil || depth > 64 {
		_, _ = h.Write([]byte{'N'})
		return
	}
	switch node.Kind {
	case yaml.AliasNode:
		if node.Alias == nil {
			_, _ = h.Write([]byte{'N'})
			return
		}
		hashCanonicalYAMLNode(h, lenBuf, node.Alias, depth+1)
	case yaml.DocumentNode:
		if len(node.Content) == 0 {
			_, _ = h.Write([]byte{'N'})
			return
		}
		hashCanonicalYAMLNode(h, lenBuf, node.Content[0], depth+1)
	case yaml.ScalarNode:
		tag := node.ShortTag()
		if tag == "!!null" {
			_, _ = h.Write([]byte{'N'})
			return
		}
		_, _ = h.Write([]byte{'S'})
		hashCanonicalYAMLString(h, lenBuf, tag)
		if tag == "!!bool" {
			hashCanonicalYAMLString(h, lenBuf, strings.ToLower(node.Value))
		} else {
			hashCanonicalYAMLString(h, lenBuf, node.Value)
		}
	case yaml.SequenceNode:
		_, _ = h.Write([]byte{'['})
		binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(node.Content)))
		_, _ = h.Write(lenBuf[:])
		for _, child := range node.Content {
			hashCanonicalYAMLNode(h, lenBuf, child, depth+1)
		}
		_, _ = h.Write([]byte{']'})
	case yaml.MappingNode:
		type kvPair struct {
			key *yaml.Node
			val *yaml.Node
		}
		n := len(node.Content) / 2
		pairs := make([]kvPair, 0, n)
		for i := 0; i+1 < len(node.Content); i += 2 {
			pairs = append(pairs, kvPair{key: node.Content[i], val: node.Content[i+1]})
		}
		sort.Slice(pairs, func(i, j int) bool {
			ki, kj := pairs[i].key, pairs[j].key
			if ki.Value != kj.Value {
				return ki.Value < kj.Value
			}
			return ki.ShortTag() < kj.ShortTag()
		})
		_, _ = h.Write([]byte{'{'})
		binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(pairs)))
		_, _ = h.Write(lenBuf[:])
		for _, p := range pairs {
			hashCanonicalYAMLNode(h, lenBuf, p.key, depth+1)
			hashCanonicalYAMLNode(h, lenBuf, p.val, depth+1)
		}
		_, _ = h.Write([]byte{'}'})
	default:
		_, _ = h.Write([]byte{'?'})
	}
}

func diffSubscriptionFingerprints(oldMap, newMap map[string][32]byte) (added, removed, changed []string) {
	added, removed, changed = []string{}, []string{}, []string{}
	for name, newHash := range newMap {
		if oldHash, exists := oldMap[name]; !exists {
			added = append(added, name)
		} else if oldHash != newHash {
			changed = append(changed, name)
		}
	}
	for name := range oldMap {
		if _, exists := newMap[name]; !exists {
			removed = append(removed, name)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	sort.Strings(changed)
	return added, removed, changed
}

func sequenceContent(node *yaml.Node) []*yaml.Node {
	if node == nil || node.Kind != yaml.SequenceNode {
		return nil
	}
	return node.Content
}

func rollbackMergedSubscription(dataRoot string, identity string) (SubscriptionDiff, error) {
	subscriptionCacheMu.Lock()
	defer subscriptionCacheMu.Unlock()
	previous, err := os.ReadFile(filepath.Join(dataRoot, subscriptionPreviousFileName))
	if err != nil {
		return SubscriptionDiff{}, errors.New("没有可回滚的上一版订阅")
	}
	if !parsableProfileYAML(previous) {
		return SubscriptionDiff{}, errors.New("上一版订阅损坏，无法回滚")
	}
	previousIdentity, err := os.ReadFile(filepath.Join(dataRoot, subscriptionPreviousIdentityFileName))
	currentIdentity, currentErr := os.ReadFile(filepath.Join(dataRoot, subscriptionSourceFileName))
	if err != nil || currentErr != nil ||
		!subscriptionIdentityMatches(previousIdentity, identity) ||
		!subscriptionIdentityMatches(currentIdentity, identity) {
		return SubscriptionDiff{}, errors.New("订阅源已变更或版本记录不完整，无法回滚到其他订阅源")
	}
	current, err := os.ReadFile(filepath.Join(dataRoot, subscriptionCacheFileName))
	if err != nil {
		return SubscriptionDiff{}, err
	}
	diff := computeSubscriptionDiff(current, previous)
	if err = storage.WritePrivateFileAtomic(filepath.Join(dataRoot, subscriptionCacheFileName), previous); err != nil {
		return SubscriptionDiff{}, err
	}
	if err = storage.WritePrivateFileAtomic(filepath.Join(dataRoot, subscriptionPinFileName), []byte(subscriptionSourceHash(identity))); err != nil {
		return SubscriptionDiff{}, err
	}
	return diff, nil
}
