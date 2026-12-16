package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"net-router/internal/network"
	"net-router/internal/storage"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	ruleDraftDirName  = "rule-drafts"
	ruleDraftFileName = "draft.json"
	ruleDraftVersion  = 1
	ruleEditUndoLimit = 50
)

// RuleKind identifies one editable rule collection.
type RuleKind string

const (
	RuleKindDomain       RuleKind = "domain"
	RuleKindProgram      RuleKind = "program"
	RuleKindAccess       RuleKind = "access"
	RuleKindSubscription RuleKind = "subscription"
)

// RuleEditSnapshot is the editable part of the persisted configuration. It is
// stored in the draft file so a draft never changes the live configuration and
// can be restored after a crash.
type RuleEditSnapshot struct {
	RouteRules    []RouteRule
	DomainRules   []DomainRule
	ProgramRules  []ProgramRule
	Subscriptions []SubscriptionSource
}

// RuleEditorState is the draft state exposed to the view. It is only mutated on
// the UI thread; background apply uses win.Update to publish its result.
type RuleEditorState struct {
	RouteRules    []RouteRule
	DomainRules   []DomainRule
	ProgramRules  []ProgramRule
	Subscriptions []SubscriptionSource
	Dirty         bool
	PendingCount  int
	UpdatedAt     string
	BaseStale     bool
}

// RuleEditChange describes one rule that differs between the draft base and the
// current draft.
type RuleEditChange struct {
	Action string
	Kind   RuleKind
	ID     string
	Name   string
	Detail string
}

// RuleConflict is a blocking error or a non-blocking warning found before apply.
type RuleConflict struct {
	Severity string
	Kind     RuleKind
	RuleIDs  []string
	Target   string
	Detail   string
}

// RuleEditPreview is the complete pending-change summary shown before apply.
type RuleEditPreview struct {
	Changes   []RuleEditChange
	Pending   int
	Adds      int
	Updates   int
	Deletes   int
	CanApply  bool
	Conflicts []RuleConflict
}

// RuleEditorView is a read-only snapshot for rendering.
type RuleEditorView struct {
	Draft         RuleEditorState
	Preview       RuleEditPreview
	Status        RuleApplyStatus
	UndoAvailable bool
}

// RuleApplyStatus tracks the last unified rule apply. It survives a failed
// apply so the same draft can be retried without re-entering the edits.
type RuleApplyStatus struct {
	Applying       bool
	RetryAvailable bool
	LastError      string
	LastAppliedAt  string
	LastAttemptAt  string
	LastResult     string
	Runner         serialStatus
}

type ruleDraftFile struct {
	Version   int
	UpdatedAt string
	Base      RuleEditSnapshot
	Working   RuleEditSnapshot
	Undo      []RuleEditSnapshot
}

type ruleEditSession struct {
	Loaded    bool
	Base      RuleEditSnapshot
	Working   RuleEditSnapshot
	Undo      []RuleEditSnapshot
	BaseStale bool
	UpdatedAt string
}

// RuleDraftStore persists the edit buffer outside the live configuration files.
// Store.List ignores subdirectories, so this path cannot be mistaken for a
// network backup.
type RuleDraftStore struct {
	Root string
}

func (s RuleDraftStore) Path() string {
	return filepath.Join(s.Root, ruleDraftDirName, ruleDraftFileName)
}

func (s RuleDraftStore) Load() (ruleDraftFile, bool, error) {
	raw, err := os.ReadFile(s.Path())
	if errors.Is(err, os.ErrNotExist) {
		return ruleDraftFile{}, false, nil
	}
	if err != nil {
		return ruleDraftFile{}, false, err
	}
	var draft ruleDraftFile
	if err = json.Unmarshal(raw, &draft); err != nil {
		return ruleDraftFile{}, false, errors.New("规则草稿文件损坏")
	}
	if draft.Version != ruleDraftVersion {
		return ruleDraftFile{}, false, errors.New("规则草稿文件版本不受支持")
	}
	return draft, true, nil
}

func (s RuleDraftStore) Save(draft ruleDraftFile) error {
	draft.Version = ruleDraftVersion
	raw, err := json.MarshalIndent(draft, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Join(s.Root, ruleDraftDirName)
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	return storage.WritePrivateFileAtomic(s.Path(), raw)
}

func (s RuleDraftStore) Delete() error {
	err := os.Remove(s.Path())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// The directory is only a container for the single draft file.
	_ = os.Remove(filepath.Join(s.Root, ruleDraftDirName))
	return nil
}

func cloneRuleEditSnapshot(snapshot RuleEditSnapshot) RuleEditSnapshot {
	return RuleEditSnapshot{
		RouteRules:    append([]RouteRule(nil), snapshot.RouteRules...),
		DomainRules:   append([]DomainRule(nil), snapshot.DomainRules...),
		ProgramRules:  append([]ProgramRule(nil), snapshot.ProgramRules...),
		Subscriptions: append([]SubscriptionSource(nil), snapshot.Subscriptions...),
	}
}

// schemeSubscriptionsForSave keeps subscription draft edits out of unrelated
// scheme/settings saves. Only ApplyRuleDraft may commit them.
func (a *App) schemeSubscriptionsForSave() []SubscriptionSource {
	a.ruleEditMu.Lock()
	defer a.ruleEditMu.Unlock()
	if a.ruleEditSession.Loaded &&
		!subscriptionsEqual(a.ruleEditSession.Base.Subscriptions, a.ruleEditSession.Working.Subscriptions) {
		return append([]SubscriptionSource(nil), a.ruleEditSession.Base.Subscriptions...)
	}
	return append([]SubscriptionSource(nil), a.subscriptions...)
}

func subscriptionsEqual(left, right []SubscriptionSource) bool {
	return snapshotFingerprint(RuleEditSnapshot{Subscriptions: left}) ==
		snapshotFingerprint(RuleEditSnapshot{Subscriptions: right})
}

func (a *App) ruleEditHasSubscriptionDraft() bool {
	a.ruleEditMu.Lock()
	defer a.ruleEditMu.Unlock()
	return a.ruleEditSession.Loaded &&
		!subscriptionsEqual(a.ruleEditSession.Base.Subscriptions, a.ruleEditSession.Working.Subscriptions)
}

func (s RuleEditSnapshot) clone() RuleEditSnapshot { return cloneRuleEditSnapshot(s) }

func loadPersistedRuleEditSnapshot(root string) (RuleEditSnapshot, error) {
	rules, err := (RouteRuleStore{Root: root}).LoadOrRepair()
	if err != nil {
		return RuleEditSnapshot{}, err
	}
	policy, err := (RoutingPolicyStore{Root: root}).Load()
	if err != nil {
		return RuleEditSnapshot{}, err
	}
	snapshot := RuleEditSnapshot{
		RouteRules:   rules,
		DomainRules:  policy.DomainRules,
		ProgramRules: policy.Programs,
	}
	scheme, err := (SchemeStore{Root: root}).Load()
	if err != nil {
		return RuleEditSnapshot{}, err
	}
	if scheme != nil {
		snapshot.Subscriptions = schemeSubscriptionSources(*scheme, false)
	}
	return snapshot, nil
}

func (a *App) ruleEditRoot() string {
	if a.engine.Store.Root != "" {
		return a.engine.Store.Root
	}
	if a.schemeStore.Root != "" {
		return a.schemeStore.Root
	}
	return a.ruleStore.Root
}

// ensureRuleEditor loads the persisted base and the draft file exactly once.
// Subsequent refreshes use prepareRuleEditorRefresh, which never overwrites a
// dirty draft.
func (a *App) ensureRuleEditor() error {
	a.ruleEditMu.Lock()
	defer a.ruleEditMu.Unlock()
	return a.ensureRuleEditorLocked()
}

func (a *App) ensureRuleEditorLocked() error {
	if a.ruleEditSession.Loaded {
		return nil
	}
	persisted, err := loadPersistedRuleEditSnapshot(a.ruleEditRoot())
	if err != nil {
		return err
	}
	return a.loadRuleEditorFromDiskLocked(persisted, a.snapshot, a.subscriptions)
}

func (a *App) loadRuleEditorFromDiskLocked(persisted RuleEditSnapshot, networkSnapshot network.Snapshot, fallbackSubs []SubscriptionSource) error {
	draft, exists, err := (RuleDraftStore{Root: a.ruleEditRoot()}).Load()
	if err != nil {
		return err
	}
	if !exists && len(persisted.Subscriptions) == 0 && len(fallbackSubs) > 0 {
		// Legacy/test paths may populate the in-memory list before the first
		// refresh. Seed the base from it rather than silently dropping edits.
		persisted.Subscriptions = normalizeSubscriptionSources(fallbackSubs)
	}
	session := ruleEditSession{Loaded: true, Base: persisted.clone(), Working: persisted.clone()}
	if exists {
		session.Base = draft.Base.clone()
		session.Working = draft.Working.clone()
		session.Undo = cloneSnapshots(draft.Undo)
		session.UpdatedAt = draft.UpdatedAt
		session.BaseStale = !snapshotsEqual(session.Base, persisted)
		if snapshotsEqual(session.Base, session.Working) {
			// An empty draft would silently pin an old view after the live
			// configuration changed elsewhere; drop it and use the fresh base.
			_ = (RuleDraftStore{Root: a.ruleEditRoot()}).Delete()
			session = ruleEditSession{Loaded: true, Base: persisted.clone(), Working: persisted.clone()}
		}
	}
	a.ruleEditSession = session
	a.ruleEdit = ruleEditorStateFromSession(session)
	a.ruleEditPreview = buildRuleEditPreview(session, networkSnapshot)
	a.ruleEditConflicts = append([]RuleConflict(nil), a.ruleEditPreview.Conflicts...)
	return nil
}

// prepareRuleEditorRefresh is called from tests or the UI thread; background
// refreshes should call prepareRuleEditorRefreshWithSnapshot so they never read
// UI-owned fields without synchronization.
func (a *App) prepareRuleEditorRefresh(persisted RuleEditSnapshot) (RuleEditSnapshot, error) {
	return a.prepareRuleEditorRefreshWithSnapshot(persisted, a.snapshot, a.subscriptions)
}

func (a *App) prepareRuleEditorRefreshWithSnapshot(persisted RuleEditSnapshot, networkSnapshot network.Snapshot, fallbackSubs []SubscriptionSource) (RuleEditSnapshot, error) {
	a.ruleEditMu.Lock()
	defer a.ruleEditMu.Unlock()
	if !a.ruleEditSession.Loaded {
		if err := a.loadRuleEditorFromDiskLocked(persisted, networkSnapshot, fallbackSubs); err != nil {
			return persisted.clone(), err
		}
		return a.ruleEditSession.Working.clone(), nil
	}
	if !snapshotsEqual(a.ruleEditSession.Base, a.ruleEditSession.Working) {
		a.ruleEditSession.BaseStale = !snapshotsEqual(a.ruleEditSession.Base, persisted)
		a.ruleEdit = ruleEditorStateFromSession(a.ruleEditSession)
		return a.ruleEditSession.Working.clone(), nil
	}
	a.ruleEditSession.Base = persisted.clone()
	a.ruleEditSession.Working = persisted.clone()
	a.ruleEditSession.Undo = nil
	a.ruleEditSession.BaseStale = false
	a.ruleEdit = ruleEditorStateFromSession(a.ruleEditSession)
	return a.ruleEditSession.Working.clone(), nil
}

// applyRuleEditorUI publishes the refresh snapshot and rebinds the list fields
// the existing pages already use.
func (a *App) applyRuleEditorUI(snapshot RuleEditSnapshot, networkSnapshot network.Snapshot, scheme *DesktopScheme) {
	a.ruleEditMu.Lock()
	// A refresh may finish after the user edited the draft. Keep the newer
	// working copy in that case; only a still-matching editor adopts the
	// refresh snapshot.
	if !a.ruleEditSession.Loaded {
		a.ruleEditSession = ruleEditSession{Loaded: true, Base: snapshot.clone(), Working: snapshot.clone()}
	} else if snapshotsEqual(a.ruleEditSession.Working, snapshot) {
		a.ruleEditSession.Working = snapshot.clone()
		if snapshotsEqual(a.ruleEditSession.Base, a.ruleEditSession.Working) {
			a.ruleEditSession.Base = snapshot.clone()
		}
	}
	session := a.ruleEditSession
	a.ruleEdit = ruleEditorStateFromSession(session)
	a.ruleEditPreview = buildRuleEditPreview(session, networkSnapshot)
	a.ruleEditConflicts = append([]RuleConflict(nil), a.ruleEditPreview.Conflicts...)
	a.routeRules = bindBuiltInRules(session.Working.RouteRules, networkSnapshot, schemeOrDefault(scheme))
	a.domainRules = append([]DomainRule(nil), session.Working.DomainRules...)
	a.programs = append([]ProgramRule(nil), session.Working.ProgramRules...)
	a.subscriptions = append([]SubscriptionSource(nil), session.Working.Subscriptions...)
	a.topo.rulesRev++
	a.ruleEditMu.Unlock()
}

func ruleEditorStateFromSession(session ruleEditSession) RuleEditorState {
	return RuleEditorState{
		RouteRules:    session.Working.RouteRules,
		DomainRules:   session.Working.DomainRules,
		ProgramRules:  session.Working.ProgramRules,
		Subscriptions: session.Working.Subscriptions,
		Dirty:         !snapshotsEqual(session.Base, session.Working),
		PendingCount:  len(diffRuleSnapshots(session.Base, session.Working)),
		UpdatedAt:     session.UpdatedAt,
		BaseStale:     session.BaseStale,
	}
}

func (a *App) publishRuleEditorLocked() {
	session := a.ruleEditSession
	a.ruleEdit = ruleEditorStateFromSession(session)
	a.ruleEditPreview = buildRuleEditPreview(session, a.snapshot)
	a.ruleEditConflicts = append([]RuleConflict(nil), a.ruleEditPreview.Conflicts...)
	a.routeRules = bindBuiltInRules(session.Working.RouteRules, a.snapshot, schemeOrDefault(a.scheme))
	a.domainRules = append([]DomainRule(nil), session.Working.DomainRules...)
	a.programs = append([]ProgramRule(nil), session.Working.ProgramRules...)
	a.subscriptions = append([]SubscriptionSource(nil), session.Working.Subscriptions...)
	a.topo.rulesRev++
}

// RuleEditorSnapshot returns the cached UI state. It performs no diff, disk
// I/O or publication, so it is safe to call every frame. Slices are shared
// read-only with the cached state; the UI must not mutate them.
func (a *App) RuleEditorSnapshot() RuleEditorView {
	a.ruleEditMu.Lock()
	defer a.ruleEditMu.Unlock()
	return RuleEditorView{
		Draft:         a.ruleEdit,
		Preview:       a.ruleEditPreview,
		Status:        a.ruleEditStatus,
		UndoAvailable: len(a.ruleEditSession.Undo) > 0,
	}
}

func (a *App) LoadRuleDraft() error {
	if err := a.ensureRuleEditor(); err != nil {
		a.status = "读取规则草稿失败：" + err.Error()
		return err
	}
	a.ruleEditMu.Lock()
	a.publishRuleEditorLocked()
	a.ruleEditMu.Unlock()
	a.status = "规则草稿已读取"
	return nil
}

func (a *App) RefreshRuleEditPreview() {
	if err := a.ensureRuleEditor(); err != nil {
		a.status = "读取规则草稿失败：" + err.Error()
		return
	}
	a.ruleEditMu.Lock()
	a.publishRuleEditorLocked()
	a.ruleEditMu.Unlock()
}

func (a *App) PreviewRuleChanges() RuleEditPreview {
	a.RefreshRuleEditPreview()
	a.ruleEditMu.Lock()
	defer a.ruleEditMu.Unlock()
	return a.ruleEditPreview
}

// RulePendingChanges returns the cached pending count. It intentionally does
// no disk I/O, diff or conflict scan because pages call it while rendering.
func (a *App) RulePendingChanges() int {
	a.ruleEditMu.Lock()
	defer a.ruleEditMu.Unlock()
	return a.ruleEdit.PendingCount
}

func (a *App) CheckRuleConflicts() []RuleConflict {
	a.RefreshRuleEditPreview()
	a.ruleEditMu.Lock()
	defer a.ruleEditMu.Unlock()
	return append([]RuleConflict(nil), a.ruleEditConflicts...)
}

func (a *App) pushRuleEditUndoLocked() {
	a.ruleEditSession.Undo = append(a.ruleEditSession.Undo, a.ruleEditSession.Working.clone())
	if len(a.ruleEditSession.Undo) > ruleEditUndoLimit {
		drop := len(a.ruleEditSession.Undo) - ruleEditUndoLimit
		copy(a.ruleEditSession.Undo, a.ruleEditSession.Undo[drop:])
		for i := ruleEditUndoLimit; i < len(a.ruleEditSession.Undo); i++ {
			a.ruleEditSession.Undo[i] = RuleEditSnapshot{}
		}
		a.ruleEditSession.Undo = a.ruleEditSession.Undo[:ruleEditUndoLimit]
	}
}

func (a *App) saveRuleEditDraftLocked() error {
	session := a.ruleEditSession
	session.UpdatedAt = time.Now().Format(time.RFC3339)
	draft := ruleDraftFile{
		Version:   ruleDraftVersion,
		UpdatedAt: session.UpdatedAt,
		Base:      session.Base.clone(),
		Working:   session.Working.clone(),
		Undo:      cloneSnapshots(session.Undo),
	}
	if err := (RuleDraftStore{Root: a.ruleEditRoot()}).Save(draft); err != nil {
		return fmt.Errorf("保存规则草稿失败：%w", err)
	}
	a.ruleEditSession.UpdatedAt = session.UpdatedAt
	return nil
}

func (a *App) restoreRuleEditSessionLocked(snapshot ruleEditSession) {
	a.ruleEditSession = snapshot
	a.publishRuleEditorLocked()
}

func cloneSnapshots(values []RuleEditSnapshot) []RuleEditSnapshot {
	out := make([]RuleEditSnapshot, 0, len(values))
	for _, value := range values {
		out = append(out, value.clone())
	}
	return out
}

func snapshotsEqual(left, right RuleEditSnapshot) bool {
	return snapshotFingerprint(left) == snapshotFingerprint(right)
}

// snapshotFingerprint ignores timestamps and slice order so refreshes and
// normalization cannot make an untouched draft look dirty.
func snapshotFingerprint(snapshot RuleEditSnapshot) string {
	var builder strings.Builder
	rules := append([]RouteRule(nil), snapshot.RouteRules...)
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })
	for _, rule := range rules {
		fmt.Fprintf(&builder, "a|%s|%s|%s|%s|%s|%s|%t|%s|%s|%s\n",
			rule.ID, rule.Match, rule.Kind, rule.TargetID, rule.TargetName, rule.DNS, rule.Enabled, effectiveOfflinePolicy(rule), rule.FallbackID, rule.FallbackName)
	}
	domains := append([]DomainRule(nil), snapshot.DomainRules...)
	sort.Slice(domains, func(i, j int) bool { return domains[i].ID < domains[j].ID })
	for _, rule := range domains {
		fmt.Fprintf(&builder, "d|%s|%s|%s|%s|%s|%t\n",
			rule.ID, strings.ToLower(rule.Target), rule.Kind, rule.Mode, rule.ProxyGroup, rule.Enabled)
	}
	programs := append([]ProgramRule(nil), snapshot.ProgramRules...)
	sort.Slice(programs, func(i, j int) bool { return programs[i].ID < programs[j].ID })
	for _, rule := range programs {
		fmt.Fprintf(&builder, "p|%s|%s|%s|%s|%s|%s|%s|%t\n",
			rule.ID, strings.ToLower(rule.Process), strings.ToLower(rule.Path),
			rule.SHA256, rule.Publisher, rule.Mode, rule.ProxyGroup, rule.Enabled)
	}
	subscriptions := append([]SubscriptionSource(nil), snapshot.Subscriptions...)
	sort.Slice(subscriptions, func(i, j int) bool { return subscriptions[i].ID < subscriptions[j].ID })
	for _, source := range subscriptions {
		fmt.Fprintf(&builder, "s|%s|%s|%s|%s|%t|%d\n",
			source.ID, source.Name, source.URL, source.ProfileSource, source.Enabled, source.Priority)
	}
	return builder.String()
}

func diffRuleSnapshots(base, working RuleEditSnapshot) []RuleEditChange {
	changes := []RuleEditChange{}
	changes = append(changes, diffRouteRules(base.RouteRules, working.RouteRules)...)
	changes = append(changes, diffDomainRules(base.DomainRules, working.DomainRules)...)
	changes = append(changes, diffProgramRules(base.ProgramRules, working.ProgramRules)...)
	changes = append(changes, diffSubscriptions(base.Subscriptions, working.Subscriptions)...)
	sort.SliceStable(changes, func(i, j int) bool {
		if changes[i].Kind != changes[j].Kind {
			return changes[i].Kind < changes[j].Kind
		}
		return changes[i].ID < changes[j].ID
	})
	return changes
}

func diffRouteRules(base, working []RouteRule) []RuleEditChange {
	before := make(map[string]RouteRule, len(base))
	for _, rule := range base {
		before[rule.ID] = rule
	}
	changes := []RuleEditChange{}
	for _, rule := range working {
		old, ok := before[rule.ID]
		if !ok {
			changes = append(changes, RuleEditChange{Action: "add", Kind: RuleKindAccess, ID: rule.ID, Name: rule.Match, Detail: accessRuleSummary(rule)})
			continue
		}
		delete(before, rule.ID)
		detail := routeRuleFieldChanges(old, rule)
		if detail != "" {
			changes = append(changes, RuleEditChange{Action: "update", Kind: RuleKindAccess, ID: rule.ID, Name: rule.Match, Detail: detail})
		}
	}
	for _, rule := range base {
		if _, ok := before[rule.ID]; ok {
			changes = append(changes, RuleEditChange{Action: "delete", Kind: RuleKindAccess, ID: rule.ID, Name: rule.Match, Detail: "删除访问规则"})
		}
	}
	return changes
}

func accessRuleSummary(rule RouteRule) string {
	if rule.TargetName == "" {
		return "新增访问规则"
	}
	return "新增访问规则，出口 " + rule.TargetName
}

func routeRuleFieldChanges(old, next RouteRule) string {
	parts := []string{}
	if old.Match != next.Match {
		parts = append(parts, "目标 "+old.Match+" → "+next.Match)
	}
	if old.TargetID != next.TargetID || old.TargetName != next.TargetName {
		parts = append(parts, "出口 "+old.TargetName+" → "+next.TargetName)
	}
	if effectiveOfflinePolicy(old) != effectiveOfflinePolicy(next) || old.FallbackID != next.FallbackID || old.FallbackName != next.FallbackName {
		parts = append(parts, "断线处理已调整" + fallbackText(next.FallbackName, ""))
	}
	if old.DNS != next.DNS {
		parts = append(parts, "解析 DNS "+fallbackText(old.DNS, "自动")+" → "+fallbackText(next.DNS, "自动"))
	}
	if old.Enabled != next.Enabled {
		parts = append(parts, enabledChange(old.Enabled, next.Enabled))
	}
	return strings.Join(parts, "；")
}

func diffDomainRules(base, working []DomainRule) []RuleEditChange {
	before := make(map[string]DomainRule, len(base))
	for _, rule := range base {
		before[rule.ID] = rule
	}
	changes := []RuleEditChange{}
	for _, rule := range working {
		old, ok := before[rule.ID]
		if !ok {
			changes = append(changes, RuleEditChange{Action: "add", Kind: RuleKindDomain, ID: rule.ID, Name: rule.Target, Detail: domainRuleSummary(rule)})
			continue
		}
		delete(before, rule.ID)
		detail := domainRuleFieldChanges(old, rule)
		if detail != "" {
			changes = append(changes, RuleEditChange{Action: "update", Kind: RuleKindDomain, ID: rule.ID, Name: rule.Target, Detail: detail})
		}
	}
	for _, rule := range base {
		if _, ok := before[rule.ID]; ok {
			changes = append(changes, RuleEditChange{Action: "delete", Kind: RuleKindDomain, ID: rule.ID, Name: rule.Target, Detail: "删除域名分流规则"})
		}
	}
	return changes
}

func domainRuleSummary(rule DomainRule) string {
	if rule.Mode == "proxy" {
		return "新增域名规则，代理组 " + rule.ProxyGroup
	}
	return "新增域名规则，直连"
}

func domainRuleFieldChanges(old, next DomainRule) string {
	parts := []string{}
	if !strings.EqualFold(old.Target, next.Target) {
		parts = append(parts, "目标 "+old.Target+" → "+next.Target)
	}
	if old.Mode != next.Mode || old.ProxyGroup != next.ProxyGroup {
		parts = append(parts, "线路 "+ruleModeLabel(old.Mode, old.ProxyGroup)+" → "+ruleModeLabel(next.Mode, next.ProxyGroup))
	}
	if old.Enabled != next.Enabled {
		parts = append(parts, enabledChange(old.Enabled, next.Enabled))
	}
	return strings.Join(parts, "；")
}

func diffProgramRules(base, working []ProgramRule) []RuleEditChange {
	before := make(map[string]ProgramRule, len(base))
	for _, rule := range base {
		before[rule.ID] = rule
	}
	changes := []RuleEditChange{}
	for _, rule := range working {
		old, ok := before[rule.ID]
		if !ok {
			changes = append(changes, RuleEditChange{Action: "add", Kind: RuleKindProgram, ID: rule.ID, Name: rule.Process, Detail: programRuleSummary(rule)})
			continue
		}
		delete(before, rule.ID)
		detail := programRuleFieldChanges(old, rule)
		if detail != "" {
			changes = append(changes, RuleEditChange{Action: "update", Kind: RuleKindProgram, ID: rule.ID, Name: rule.Process, Detail: detail})
		}
	}
	for _, rule := range base {
		if _, ok := before[rule.ID]; ok {
			changes = append(changes, RuleEditChange{Action: "delete", Kind: RuleKindProgram, ID: rule.ID, Name: rule.Process, Detail: "删除程序分流规则"})
		}
	}
	return changes
}

func programRuleSummary(rule ProgramRule) string {
	if rule.Mode == "proxy" {
		return "新增程序规则，代理组 " + rule.ProxyGroup
	}
	return "新增程序规则，直连"
}

func programRuleFieldChanges(old, next ProgramRule) string {
	parts := []string{}
	if old.Process != next.Process {
		parts = append(parts, "程序 "+old.Process+" → "+next.Process)
	}
	if old.Path != next.Path {
		parts = append(parts, "路径 "+fallbackText(old.Path, "按名称")+" → "+fallbackText(next.Path, "按名称"))
	}
	if old.SHA256 != next.SHA256 || old.Publisher != next.Publisher {
		parts = append(parts, "校验信息已修改")
	}
	if old.Mode != next.Mode || old.ProxyGroup != next.ProxyGroup {
		parts = append(parts, "线路 "+ruleModeLabel(old.Mode, old.ProxyGroup)+" → "+ruleModeLabel(next.Mode, next.ProxyGroup))
	}
	if old.Enabled != next.Enabled {
		parts = append(parts, enabledChange(old.Enabled, next.Enabled))
	}
	return strings.Join(parts, "；")
}

func diffSubscriptions(base, working []SubscriptionSource) []RuleEditChange {
	before := make(map[string]SubscriptionSource, len(base))
	for _, source := range base {
		before[source.ID] = source
	}
	changes := []RuleEditChange{}
	for _, source := range working {
		old, ok := before[source.ID]
		if !ok {
			changes = append(changes, RuleEditChange{Action: "add", Kind: RuleKindSubscription, ID: source.ID, Name: source.Name, Detail: "新增订阅源"})
			continue
		}
		delete(before, source.ID)
		detail := subscriptionFieldChanges(old, source)
		if detail != "" {
			changes = append(changes, RuleEditChange{Action: "update", Kind: RuleKindSubscription, ID: source.ID, Name: source.Name, Detail: detail})
		}
	}
	for _, source := range base {
		if _, ok := before[source.ID]; ok {
			changes = append(changes, RuleEditChange{Action: "delete", Kind: RuleKindSubscription, ID: source.ID, Name: source.Name, Detail: "删除订阅源"})
		}
	}
	return changes
}

func subscriptionFieldChanges(old, next SubscriptionSource) string {
	parts := []string{}
	if old.Name != next.Name {
		parts = append(parts, "名称 "+old.Name+" → "+next.Name)
	}
	if old.URL != next.URL {
		parts = append(parts, "订阅地址已修改")
	}
	if old.ProfileSource != next.ProfileSource {
		parts = append(parts, "本地 YAML 路径已修改")
	}
	if old.Enabled != next.Enabled {
		parts = append(parts, enabledChange(old.Enabled, next.Enabled))
	}
	if old.Priority != next.Priority {
		parts = append(parts, fmt.Sprintf("优先级 %d → %d", old.Priority, next.Priority))
	}
	return strings.Join(parts, "；")
}

func enabledChange(old, next bool) string {
	if next {
		return "停用 → 启用"
	}
	return "启用 → 停用"
}

func ruleModeLabel(mode, group string) string {
	if mode == "proxy" {
		return "代理（" + group + "）"
	}
	return "直连"
}

func buildRuleEditPreview(session ruleEditSession, snapshot network.Snapshot) RuleEditPreview {
	changes := diffRuleSnapshots(session.Base, session.Working)
	preview := RuleEditPreview{Changes: changes, Pending: len(changes)}
	for _, change := range changes {
		switch change.Action {
		case "add":
			preview.Adds++
		case "update":
			preview.Updates++
		case "delete":
			preview.Deletes++
		}
	}
	preview.Conflicts = detectRuleConflicts(session.Working, snapshot)
	preview.CanApply = preview.Pending > 0
	for _, conflict := range preview.Conflicts {
		if conflict.Severity == "error" {
			preview.CanApply = false
			break
		}
	}
	return preview
}

func detectRuleConflicts(working RuleEditSnapshot, snapshot network.Snapshot) []RuleConflict {
	conflicts := []RuleConflict{}
	add := func(severity string, kind RuleKind, ids []string, target, detail string) {
		conflicts = append(conflicts, RuleConflict{Severity: severity, Kind: kind, RuleIDs: ids, Target: target, Detail: detail})
	}

	// IDs are the edit key; a duplicate ID makes an edit ambiguous.
	seenRouteID := map[string]bool{}
	for _, rule := range working.RouteRules {
		if seenRouteID[rule.ID] {
			add("error", RuleKindAccess, []string{rule.ID}, rule.Match, "访问规则 ID 重复")
		}
		seenRouteID[rule.ID] = true
		if effectiveOfflinePolicy(rule) == OfflineBackup && rule.TargetID != "" && rule.TargetID == rule.FallbackID {
			add("error", RuleKindAccess, []string{rule.ID}, rule.Match, "目标网卡与备用网卡相同，请先修改断线策略")
		}
	}
	seenDomainID := map[string]bool{}
	seenDomainKey := map[string]string{}
	for _, rule := range working.DomainRules {
		if seenDomainID[rule.ID] {
			add("error", RuleKindDomain, []string{rule.ID}, rule.Target, "域名规则 ID 重复")
		}
		seenDomainID[rule.ID] = true
		key := rule.Kind + "|" + strings.ToLower(rule.Target)
		if other, ok := seenDomainKey[key]; ok {
			add("error", RuleKindDomain, []string{other, rule.ID}, rule.Target, "同一目标存在重复域名规则")
		}
		seenDomainKey[key] = rule.ID
		if rule.Mode == "proxy" && strings.TrimSpace(rule.ProxyGroup) == "" {
			add("error", RuleKindDomain, []string{rule.ID}, rule.Target, "使用代理时必须选择代理组")
		}
	}
	seenProgramID := map[string]bool{}
	seenProgramKey := map[string]string{}
	for _, rule := range working.ProgramRules {
		if seenProgramID[rule.ID] {
			add("error", RuleKindProgram, []string{rule.ID}, rule.Process, "程序规则 ID 重复")
		}
		seenProgramID[rule.ID] = true
		key := programRuleKey(rule)
		if other, ok := seenProgramKey[key]; ok {
			add("error", RuleKindProgram, []string{other, rule.ID}, rule.Process, "同一程序存在重复分流规则")
		}
		seenProgramKey[key] = rule.ID
		if rule.Mode == "proxy" && strings.TrimSpace(rule.ProxyGroup) == "" {
			add("error", RuleKindProgram, []string{rule.ID}, rule.Process, "使用代理时必须选择代理组")
		}
	}
	seenSubscriptionID := map[string]bool{}
	enabledSubscriptions := 0
	for _, source := range working.Subscriptions {
		if seenSubscriptionID[source.ID] {
			add("error", RuleKindSubscription, []string{source.ID}, source.Name, "订阅源 ID 重复")
		}
		seenSubscriptionID[source.ID] = true
		if source.Enabled {
			enabledSubscriptions++
		}
	}
	if len(working.Subscriptions) > 0 && enabledSubscriptions == 0 {
		add("warning", RuleKindSubscription, nil, "订阅源", "所有订阅源均已停用，代理配置将无法生成")
	}

	// Access rules bind traffic to a physical NIC. A missing NIC is a warning
	// because it may reconnect, but it is worth showing before apply.
	if len(snapshot.Adapters) > 0 {
		for _, rule := range working.RouteRules {
			if !rule.Enabled {
				continue
			}
			adapter, err := routeRuleAdapter(snapshot, rule.TargetID, rule.TargetName)
			if err != nil {
				add("warning", RuleKindAccess, []string{rule.ID}, rule.Match, "目标网卡不可用："+fallbackText(rule.TargetName, rule.TargetID))
				continue
			}
			if !adapter.Up {
				switch effectiveOfflinePolicy(rule) {
				case OfflineDefault:
					add("info", RuleKindAccess, []string{rule.ID}, rule.Match, "目标网卡离线，将改走默认上网出口")
				case OfflineBackup:
					if _, backupErr := routeRuleAdapter(snapshot, rule.FallbackID, rule.FallbackName); backupErr != nil {
						add("warning", RuleKindAccess, []string{rule.ID}, rule.Match, "目标与备用网卡均不可用，应用后该目标访问将暂停")
					}
				default:
					add("warning", RuleKindAccess, []string{rule.ID}, rule.Match, "目标网卡离线，应用后该目标访问将暂停")
				}
			}
		}
	}

	// Overlapping IP targets between an access route and a domain rule produce
	// two competing decisions for the same traffic.
	seenAccessPrefix := map[string]RouteRule{}
	for _, rule := range working.RouteRules {
		if !rule.Enabled || rule.Kind != "ip" {
			continue
		}
		seenAccessPrefix[rule.Match] = rule
	}
	for _, rule := range working.DomainRules {
		if !rule.Enabled || rule.Kind != "ip" {
			continue
		}
		prefix, err := netip.ParsePrefix(rule.Target)
		if err != nil {
			continue
		}
		for match, accessRule := range seenAccessPrefix {
			other, otherErr := netip.ParsePrefix(match)
			if otherErr == nil && prefixesOverlap(prefix, other) {
				add("warning", RuleKindDomain, []string{rule.ID, accessRule.ID}, rule.Target,
					"与访问规则 "+accessRule.Match+" 重叠，实际出口可能不一致")
			}
		}
	}
	seenAccessDomain := map[string]RouteRule{}
	for _, rule := range working.RouteRules {
		if rule.Enabled && rule.Kind == "domain" {
			seenAccessDomain[strings.ToLower(rule.Match)] = rule
		}
	}
	for _, rule := range working.DomainRules {
		if !rule.Enabled || rule.Kind != "domain" {
			continue
		}
		if accessRule, ok := seenAccessDomain[strings.ToLower(rule.Target)]; ok {
			add("warning", RuleKindDomain, []string{rule.ID, accessRule.ID}, rule.Target,
				"同一域名同时存在访问规则与域名分流规则")
		}
	}
	return uniqueRuleConflicts(conflicts)
}

func prefixesOverlap(left, right netip.Prefix) bool {
	return left.Overlaps(right)
}

func uniqueRuleConflicts(values []RuleConflict) []RuleConflict {
	seen := map[string]bool{}
	out := make([]RuleConflict, 0, len(values))
	for _, value := range values {
		key := value.Severity + "|" + string(value.Kind) + "|" + value.Target + "|" + value.Detail + "|" + strings.Join(value.RuleIDs, ",")
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, value)
	}
	return out
}
