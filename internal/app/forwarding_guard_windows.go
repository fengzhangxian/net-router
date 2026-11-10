package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
	"net-router/internal/logging"
	"net-router/internal/network"
)

const forwardingGuardFileName = "forwarding-guard-state.json"

type forwardingGuardState struct {
	Version   int
	AdapterID string
	Original  bool
}

// peekForwardingGuardState reads the guard record without quarantining it.
func peekForwardingGuardState(path string) (forwardingGuardState, bool, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return forwardingGuardState{}, false, nil
	}
	if err != nil {
		return forwardingGuardState{}, false, err
	}
	var state forwardingGuardState
	if err = json.Unmarshal(raw, &state); err != nil || state.AdapterID == "" {
		return forwardingGuardState{}, false, fmt.Errorf("%w：%s", errStateUnreadable, forwardingGuardFileName)
	}
	if state.Version == 0 {
		state.Version = stateFileVersion
	}
	if state.Version > stateFileVersion {
		return forwardingGuardState{}, false, fmt.Errorf("%w：%s 版本 %d", errStateUnsupportedVersion, forwardingGuardFileName, state.Version)
	}
	return state, true, nil
}

func loadForwardingGuardState(path string) (forwardingGuardState, bool, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return forwardingGuardState{}, false, nil
	}
	if err != nil {
		return forwardingGuardState{}, false, err
	}
	var state forwardingGuardState
	if err = json.Unmarshal(raw, &state); err != nil {
		if _, quarantineErr := quarantineStateFile(path); quarantineErr != nil {
			return forwardingGuardState{}, false, fmt.Errorf("出口保护恢复记录损坏且无法隔离：%w", quarantineErr)
		}
		return forwardingGuardState{}, false, fmt.Errorf("%w：%s", errStateQuarantined, forwardingGuardFileName)
	}
	if state.Version == 0 && state.AdapterID != "" {
		state.Version = stateFileVersion
		return state, true, nil
	}
	if state.Version > stateFileVersion {
		// Written by a newer build: keep it for a later upgrade.
		return forwardingGuardState{}, false, fmt.Errorf("%w：%s 版本 %d", errStateUnsupportedVersion, forwardingGuardFileName, state.Version)
	}
	if state.Version != stateFileVersion || state.AdapterID == "" {
		if _, quarantineErr := quarantineStateFile(path); quarantineErr != nil {
			return forwardingGuardState{}, false, fmt.Errorf("出口保护恢复记录损坏且无法隔离：%w", quarantineErr)
		}
		return forwardingGuardState{}, false, fmt.Errorf("%w：%s", errStateQuarantined, forwardingGuardFileName)
	}
	return state, true, nil
}

func physicalForwarding(id string, set *bool) (bool, error) {
	luid, err := network.ResolveLUID(id)
	if err != nil {
		return false, err
	}
	row, err := luid.IPInterface(windows.AF_INET)
	if err != nil {
		return false, err
	}
	old := row.ForwardingEnabled
	if set != nil && old != *set {
		row.ForwardingEnabled = *set
		row.SitePrefixLength = 0
		if err = row.Set(); err != nil {
			return old, err
		}
	}
	return old, nil
}

func reconcileForwardingGuard(root string, enabled bool, adapter network.Adapter, access func(string, *bool) (bool, error)) error {
	path := filepath.Join(root, forwardingGuardFileName)
	state, exists, err := loadForwardingGuardState(path)
	if err != nil {
		if !errors.Is(err, errStateQuarantined) {
			return err
		}
		reportQuarantinedState(root, err)
		exists = false
	}
	if exists && (!enabled || state.AdapterID != adapter.ID) {
		if _, err = access(state.AdapterID, &state.Original); err != nil {
			return fmt.Errorf("恢复出口转发状态失败：%w", err)
		}
		if err = os.Remove(path); err != nil {
			return err
		}
		exists = false
	}
	if !enabled {
		return nil
	}
	if adapter.ID == "" || adapter.Kind != "Ethernet" {
		return errors.New("出口保护只支持已选择的物理有线网卡")
	}
	current, err := access(adapter.ID, nil)
	if err != nil {
		return err
	}
	if !exists && current {
		state = forwardingGuardState{Version: stateFileVersion, AdapterID: adapter.ID, Original: current}
		if err = saveVersionedState(path, state); err != nil {
			return err
		}
	}
	if current {
		disabled := false
		if _, err = access(adapter.ID, &disabled); err != nil {
			return err
		}
		actual, readErr := access(adapter.ID, nil)
		if readErr != nil {
			return readErr
		}
		if actual {
			return errors.New("有线出口 IPv4 转发关闭后回读不一致")
		}
		logging.AppendRuntimeLog(root, "出口保护：已关闭选定有线网卡 IPv4 转发，原状态已备份")
	}
	return nil
}

func protectConfiguredEgress(root string, settings AppSettings, scheme DesktopScheme, snapshot network.Snapshot) error {
	adapter, err := snapshot.Adapter(scheme.WiredID)
	if err != nil && settings.ProtectProxyEgress {
		return err
	}
	return reconcileForwardingGuard(root, settings.ProtectProxyEgress, adapter, physicalForwarding)
}
