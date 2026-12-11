package app

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"net-router/internal/logging"
	"net-router/internal/storage"
)

const applyJournalFileName = "apply-journal.json"
const applyBackupDirName = "apply-backups"
const applyBackupRetention = 5

type applyStepRecord struct {
	Name       string
	Status     string
	Detail     string
	StartedAt  string
	FinishedAt string
}

type applyJournalState struct {
	Version    int
	ID         string
	StartedAt  string
	FinishedAt string
	Result     string
	Steps      []applyStepRecord
	Files      []string
}

type applyTransaction struct {
	root         string
	backupDir    string
	state        applyJournalState
	undo         []func() error
	postRestore  []func() error
	afterRestore []func() error
}

func beginApplyTransaction(root string, files []string) (*applyTransaction, error) {
	id := applyTransactionID()
	backupDir := filepath.Join(root, applyBackupDirName, id)
	if err := os.MkdirAll(backupDir, 0700); err != nil {
		return nil, err
	}
	tx := &applyTransaction{
		root:      root,
		backupDir: backupDir,
		state: applyJournalState{
			Version:   stateFileVersion,
			ID:        id,
			StartedAt: time.Now().Format(time.RFC3339),
			Result:    "running",
			Files:     append([]string(nil), files...),
		},
	}
	// Copy rollback files concurrently with full durability so crash recovery
	// never observes an unflushed backup while avoiding serial fsync latency.
	copyErrs := make([]error, len(files))
	var wg sync.WaitGroup
	for i, name := range files {
		i, name := i, name
		wg.Add(1)
		go func() {
			defer wg.Done()
			copyErrs[i] = backupTransactionFile(filepath.Join(root, name), filepath.Join(backupDir, name))
		}()
	}
	wg.Wait()
	for _, err := range copyErrs {
		if err != nil {
			return nil, err
		}
	}
	if err := tx.save(); err != nil {
		return nil, err
	}
	return tx, nil
}

// backupTransactionFile copies a state file before a sync. A copy is kept on
// purpose instead of a hard link: any writer that edits a file in place would
// silently change a linked backup and lose the rollback data.
func backupTransactionFile(source, backup string) error {
	raw, err := os.ReadFile(source)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return storage.WritePrivateFileAtomic(backup, raw)
}

func applyTransactionID() string {
	var raw [6]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return time.Now().Format("20060102-150405.000000000")
	}
	return time.Now().Format("20060102-150405") + "-" + hex.EncodeToString(raw[:])
}

func (t *applyTransaction) save() error {
	return saveVersionedState(filepath.Join(t.root, applyJournalFileName), t.state)
}

func (t *applyTransaction) saveFast() error {
	return saveVersionedStateFast(filepath.Join(t.root, applyJournalFileName), t.state)
}

// saveBestEffort records a journal write failure instead of discarding it.
// These writes happen on failure and rollback paths, where a silently lost
// journal update would make the next startup replay an outdated transaction.
func (t *applyTransaction) saveBestEffort(stage string) {
	if err := t.save(); err != nil {
		logging.AppendRuntimeLog(t.root, "事务日志保存失败（"+stage+"）："+err.Error())
	}
}

func (t *applyTransaction) Step(name string, fn func() error) error {
	record := applyStepRecord{Name: name, Status: "running", StartedAt: time.Now().Format(time.RFC3339)}
	t.state.Steps = append(t.state.Steps, record)
	if err := t.saveFast(); err != nil {
		return err
	}
	err := fn()
	index := len(t.state.Steps) - 1
	t.state.Steps[index].FinishedAt = time.Now().Format(time.RFC3339)
	if err != nil {
		t.state.Steps[index].Status = "failed"
		// Keep the stage name, error type and short reason for diagnosis, but
		// never persist a controller secret or tokenized URL in the journal.
		t.state.Steps[index].Detail = logging.RedactSensitive(err.Error())
		t.saveBestEffort("步骤失败")
		return err
	}
	t.state.Steps[index].Status = "ok"
	if err = t.saveFast(); err != nil {
		return err
	}
	return nil
}

func (t *applyTransaction) OnRollback(fn func() error) {
	if fn != nil {
		t.undo = append(t.undo, fn)
	}
}

func (t *applyTransaction) OnRestore(fn func() error) {
	if fn != nil {
		t.postRestore = append(t.postRestore, fn)
	}
}

// OnRestored releases protection only after files and network state were restored
// successfully. Failure in any earlier recovery phase retains the active guards.
func (t *applyTransaction) OnRestored(fn func() error) {
	if fn != nil {
		t.afterRestore = append(t.afterRestore, fn)
	}
}

func (t *applyTransaction) Complete() error {
	t.state.Result = "success"
	t.state.FinishedAt = time.Now().Format(time.RFC3339)
	if err := t.save(); err != nil {
		return err
	}
	pruneApplyBackups(t.root)
	return nil
}

func (t *applyTransaction) Rollback(cause error) error {
	var rollbackErrors []error
	for index := len(t.undo) - 1; index >= 0; index-- {
		if err := t.undo[index](); err != nil {
			rollbackErrors = append(rollbackErrors, err)
		}
	}
	for _, name := range t.state.Files {
		// Published answers outlive a transaction and its restored runtime.
		if name == managedDNSPublicationFileName {
			continue
		}
		backup := filepath.Join(t.backupDir, name)
		raw, err := os.ReadFile(backup)
		if errors.Is(err, os.ErrNotExist) {
			if removeErr := os.Remove(filepath.Join(t.root, name)); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
				rollbackErrors = append(rollbackErrors, removeErr)
			}
			continue
		}
		if err != nil {
			rollbackErrors = append(rollbackErrors, err)
			continue
		}
		if err = storage.WritePrivateFileAtomic(filepath.Join(t.root, name), raw); err != nil {
			rollbackErrors = append(rollbackErrors, err)
		}
	}
	invalidateIPv6GuardCache(filepath.Join(t.root, ipv6EgressGuardFileName))
	invalidateAppliedFlClashRuntimeCache()
	for index := len(t.postRestore) - 1; index >= 0; index-- {
		if err := t.postRestore[index](); err != nil {
			rollbackErrors = append(rollbackErrors, err)
		}
	}
	if len(rollbackErrors) == 0 {
		for index := len(t.afterRestore) - 1; index >= 0; index-- {
			if err := t.afterRestore[index](); err != nil {
				rollbackErrors = append(rollbackErrors, err)
				break
			}
		}
	}
	t.state.Result = "rolled-back"
	if len(rollbackErrors) > 0 {
		t.state.Result = "rollback-failed"
	}
	t.state.FinishedAt = time.Now().Format(time.RFC3339)
	t.saveBestEffort("回滚结束")
	// A rolled-back transaction no longer needs its backup. Prune here too,
	// or a sync that keeps failing would pile up one directory per retry.
	pruneApplyBackups(t.root)
	if len(rollbackErrors) == 0 {
		return fmt.Errorf("%w；本次变更已回滚", cause)
	}
	return errors.Join(cause, fmt.Errorf("回滚存在错误：%w", errors.Join(rollbackErrors...)))
}

func pruneApplyBackups(root string) {
	entries, err := os.ReadDir(filepath.Join(root, applyBackupDirName))
	if err != nil {
		return
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			names = append(names, entry.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	for index, name := range names {
		if index < applyBackupRetention {
			continue
		}
		_ = os.RemoveAll(filepath.Join(root, applyBackupDirName, name))
	}
}

// recoverInterruptedApply restores the state files of a sync that never
// finished, for example after a crash or a forced shutdown. The next sync then
// reconciles the real routes, guards and FlClash runtime from consistent
// records instead of half-written ones.
func recoverInterruptedApply(root string) (bool, error) {
	state, err := loadApplyJournal(root)
	if err != nil || state.Result != "running" || state.ID == "" {
		return false, err
	}
	backupDir := filepath.Join(root, applyBackupDirName, state.ID)
	if _, statErr := os.Stat(backupDir); statErr != nil {
		return false, fmt.Errorf("事务 %s 的备份缺失：%w", state.ID, statErr)
	}
	var errs []error
	// Guard records and the route list describe changes already made to the
	// network. Rolling those files back without undoing the change would lose
	// the original values or leave untracked routes behind, so they are merged
	// instead of replaced; the next reconcile then restores the network.
	merged := map[string]bool{managedDNSPublicationFileName: true}
	if err := mergeRecoveredRouteState(root, backupDir); err != nil {
		errs = append(errs, err)
	}
	merged[proxyRoutesFileName] = true
	for _, name := range []string{ipv6EgressGuardFileName, forwardingGuardFileName} {
		merged[name] = true
		if _, statErr := os.Stat(filepath.Join(root, name)); statErr == nil {
			// The interrupted apply recorded the original values; keep them.
			continue
		}
		raw, readErr := os.ReadFile(filepath.Join(backupDir, name))
		if errors.Is(readErr, os.ErrNotExist) {
			continue
		}
		if readErr != nil {
			errs = append(errs, readErr)
			continue
		}
		if writeErr := storage.WritePrivateFileAtomic(filepath.Join(root, name), raw); writeErr != nil {
			errs = append(errs, writeErr)
		}
	}
	for _, name := range state.Files {
		if merged[name] {
			continue
		}
		target := filepath.Join(root, name)
		raw, readErr := os.ReadFile(filepath.Join(backupDir, name))
		if errors.Is(readErr, os.ErrNotExist) {
			if removeErr := os.Remove(target); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
				errs = append(errs, removeErr)
			}
			continue
		}
		if readErr != nil {
			errs = append(errs, readErr)
			continue
		}
		if writeErr := storage.WritePrivateFileAtomic(target, raw); writeErr != nil {
			errs = append(errs, writeErr)
		}
	}
	if len(errs) > 0 {
		invalidateIPv6GuardCache(filepath.Join(root, ipv6EgressGuardFileName))
		invalidateAppliedFlClashRuntimeCache()
		return false, errors.Join(errs...)
	}
	invalidateIPv6GuardCache(filepath.Join(root, ipv6EgressGuardFileName))
	invalidateAppliedFlClashRuntimeCache()
	state.Result = "recovered"
	state.FinishedAt = time.Now().Format(time.RFC3339)
	return true, saveVersionedState(filepath.Join(root, applyJournalFileName), state)
}

// mergeRecoveredRouteState keeps every route either record knows about. Routes
// the interrupted apply already added stay tracked, so the next reconcile or a
// cleanup can delete them instead of leaving them in the routing table.
func mergeRecoveredRouteState(root, backupDir string) error {
	current := loadProxyRouteState(filepath.Join(root, proxyRoutesFileName))
	backup := peekProxyRouteState(filepath.Join(backupDir, proxyRoutesFileName))
	seen := map[string]bool{}
	routes := make([]ManagedNetworkRoute, 0, len(current.Routes)+len(backup.Routes))
	for _, list := range [][]ManagedNetworkRoute{backup.Routes, current.Routes} {
		for _, route := range list {
			key := managedPhysicalKey(route)
			if seen[key] {
				continue
			}
			seen[key] = true
			routes = append(routes, route)
		}
	}
	var publicationErr error
	routes, publicationErr = mergeManagedDNSRoutes(root, routes)
	if publicationErr != nil {
		return publicationErr
	}
	if len(routes) == 0 {
		return nil
	}
	return saveProxyRouteState(filepath.Join(root, proxyRoutesFileName), routes)
}

func loadApplyJournal(root string) (applyJournalState, error) {
	path := filepath.Join(root, applyJournalFileName)
	var state applyJournalState
	exists, err := loadVersionedState(path, stateFileVersion, &state)
	if err != nil || !exists {
		return state, err
	}
	return state, nil
}
