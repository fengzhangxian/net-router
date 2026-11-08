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
	"net-router/internal/storage"
)

const forwardingGuardFileName = "forwarding-guard-state.json"

type forwardingGuardState struct {
	AdapterID string
	Original  bool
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
	var state forwardingGuardState
	raw, err := os.ReadFile(path)
	exists := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if exists {
		if err = json.Unmarshal(raw, &state); err != nil || state.AdapterID == "" {
			return errors.New("出口保护恢复记录损坏")
		}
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
		state = forwardingGuardState{AdapterID: adapter.ID, Original: current}
		body, _ := json.Marshal(state)
		if err = storage.WritePrivateFileAtomic(path, body); err != nil {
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
