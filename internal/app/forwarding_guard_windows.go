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

type forwardingGuardEntry struct {
	AdapterID string `json:"AdapterID"`
	Original  bool   `json:"Original"`
}

type forwardingGuardState struct {
	Version   int                    `json:"Version"`
	AdapterID string                 `json:"AdapterID,omitempty"`
	Original  bool                   `json:"Original,omitempty"`
	Active    []forwardingGuardEntry `json:"Active,omitempty"`
	Pending   []forwardingGuardEntry `json:"Pending,omitempty"`
}

func (s forwardingGuardState) activeEntries() []forwardingGuardEntry {
	if len(s.Active) > 0 {
		return append([]forwardingGuardEntry(nil), s.Active...)
	}
	if s.AdapterID != "" {
		return []forwardingGuardEntry{{AdapterID: s.AdapterID, Original: s.Original}}
	}
	return nil
}

func (s *forwardingGuardState) setActive(entries []forwardingGuardEntry) {
	if len(entries) == 0 {
		s.AdapterID = ""
		s.Original = false
		s.Active = nil
		return
	}
	s.Active = append([]forwardingGuardEntry(nil), entries...)
	s.AdapterID = entries[0].AdapterID
	s.Original = entries[0].Original
}

func (s forwardingGuardState) active() bool {
	return len(s.Active) > 0 || s.AdapterID != ""
}

func validForwardingGuardState(state forwardingGuardState) bool {
	if !state.active() && len(state.Pending) == 0 {
		return false
	}
	for _, entry := range state.Active {
		if entry.AdapterID == "" {
			return false
		}
	}
	for _, entry := range state.Pending {
		if entry.AdapterID == "" {
			return false
		}
	}
	return true
}

var errForwardingInterfaceNotFound = errors.New("网卡不存在")

func forwardingInterfaceMissing(err error) bool {
	return errors.Is(err, errForwardingInterfaceNotFound) ||
		errors.Is(err, windows.ERROR_NOT_FOUND) ||
		errors.Is(err, windows.ERROR_FILE_NOT_FOUND) ||
		errors.Is(err, network.ErrIPv6InterfaceNotFound)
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
	if err = json.Unmarshal(raw, &state); err != nil || !validForwardingGuardState(state) {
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
	if state.Version == 0 && validForwardingGuardState(state) {
		state.Version = stateFileVersion
		return state, true, nil
	}
	if state.Version > stateFileVersion {
		// Written by a newer build: keep it for a later upgrade.
		return forwardingGuardState{}, false, fmt.Errorf("%w：%s 版本 %d", errStateUnsupportedVersion, forwardingGuardFileName, state.Version)
	}
	if state.Version != stateFileVersion || !validForwardingGuardState(state) {
		if _, quarantineErr := quarantineStateFile(path); quarantineErr != nil {
			return forwardingGuardState{}, false, fmt.Errorf("出口保护恢复记录损坏且无法隔离：%w", quarantineErr)
		}
		return forwardingGuardState{}, false, fmt.Errorf("%w：%s", errStateQuarantined, forwardingGuardFileName)
	}
	return state, true, nil
}

func persistForwardingGuardState(path string, state forwardingGuardState) error {
	if !state.active() && len(state.Pending) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	state.Version = stateFileVersion
	return saveVersionedState(path, state)
}

func mergeForwardingPending(pending []forwardingGuardEntry, entry forwardingGuardEntry) []forwardingGuardEntry {
	for _, existing := range pending {
		if existing.AdapterID == entry.AdapterID {
			return pending
		}
	}
	return append(pending, entry)
}

func takeForwardingPending(pending []forwardingGuardEntry, id string) (forwardingGuardEntry, []forwardingGuardEntry, bool) {
	for i, entry := range pending {
		if entry.AdapterID == id {
			out := make([]forwardingGuardEntry, 0, len(pending)-1)
			out = append(out, pending[:i]...)
			out = append(out, pending[i+1:]...)
			return entry, out, true
		}
	}
	return forwardingGuardEntry{}, pending, false
}

func retryPendingForwardingGuard(path string, state *forwardingGuardState, skipIDs map[string]bool, access func(string, *bool) (bool, error)) error {
	if len(state.Pending) == 0 {
		return nil
	}
	var errs []error
	kept := make([]forwardingGuardEntry, 0, len(state.Pending))
	for _, entry := range state.Pending {
		if skipIDs[entry.AdapterID] {
			kept = append(kept, entry)
			continue
		}
		if _, err := access(entry.AdapterID, &entry.Original); err != nil {
			kept = append(kept, entry)
			if !forwardingInterfaceMissing(err) {
				errs = append(errs, fmt.Errorf("恢复出口转发状态失败：%w", err))
			}
		}
	}
	if len(kept) == len(state.Pending) {
		return errors.Join(errs...)
	}
	state.Pending = kept
	return errors.Join(append(errs, persistForwardingGuardState(path, *state))...)
}

func physicalForwarding(id string, set *bool) (bool, error) {
	luid, err := network.ResolveLUID(id)
	if err != nil {
		return false, fmt.Errorf("%w：%w", errForwardingInterfaceNotFound, err)
	}
	row, err := luid.IPInterface(windows.AF_INET)
	if err != nil {
		if errors.Is(err, windows.ERROR_NOT_FOUND) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			return false, fmt.Errorf("%w：%w", errForwardingInterfaceNotFound, err)
		}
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

func isPhysicalForwardingAdapter(adapter network.Adapter) bool {
	return adapter.ID != "" && (adapter.Kind == "Ethernet" || adapter.Kind == "Wi-Fi")
}

func reconcileForwardingGuard(root string, enabled bool, adapter network.Adapter, access func(string, *bool) (bool, error)) error {
	var adapters []network.Adapter
	if enabled {
		adapters = []network.Adapter{adapter}
	}
	return reconcileForwardingGuards(root, enabled, adapters, access)
}

func reconcileForwardingGuards(root string, enabled bool, adapters []network.Adapter, access func(string, *bool) (bool, error)) error {
	path := filepath.Join(root, forwardingGuardFileName)
	state, exists, err := loadForwardingGuardState(path)
	if err != nil {
		if !errors.Is(err, errStateQuarantined) {
			return err
		}
		reportQuarantinedState(root, err)
		exists = false
		state = forwardingGuardState{}
	}
	desired := make([]network.Adapter, 0, len(adapters))
	desiredSet := make(map[string]bool, len(adapters))
	if enabled {
		for _, adapter := range adapters {
			if !isPhysicalForwardingAdapter(adapter) {
				return errors.New("出口保护只支持已选择的物理有线或无线网卡")
			}
			if desiredSet[adapter.ID] {
				continue
			}
			desiredSet[adapter.ID] = true
			desired = append(desired, adapter)
		}
		if len(desired) == 0 {
			return errors.New("出口保护需要至少一个可用的物理网卡")
		}
	}

	activeMap := make(map[string]forwardingGuardEntry)
	if exists {
		var keptActive []forwardingGuardEntry
		changed := false
		for _, entry := range state.activeEntries() {
			if enabled && desiredSet[entry.AdapterID] {
				activeMap[entry.AdapterID] = entry
				keptActive = append(keptActive, entry)
				continue
			}
			if _, err = access(entry.AdapterID, &entry.Original); err != nil {
				if forwardingInterfaceMissing(err) {
					state.Pending = mergeForwardingPending(state.Pending, entry)
					changed = true
				} else {
					return fmt.Errorf("恢复出口转发状态失败：%w", err)
				}
			} else {
				changed = true
			}
		}
		if changed {
			state.setActive(keptActive)
			if persistErr := persistForwardingGuardState(path, state); persistErr != nil {
				return persistErr
			}
		}
	}
	if !enabled {
		return retryPendingForwardingGuard(path, &state, nil, access)
	}

	pendingErr := retryPendingForwardingGuard(path, &state, desiredSet, access)
	var errs []error
	if pendingErr != nil {
		errs = append(errs, pendingErr)
	}
	activeEntries := state.activeEntries()
	stateChanged := false
	for _, adapter := range desired {
		if _, already := activeMap[adapter.ID]; !already {
			if recovered, rest, ok := takeForwardingPending(state.Pending, adapter.ID); ok {
				state.Pending = rest
				activeMap[adapter.ID] = recovered
				activeEntries = append(activeEntries, recovered)
				stateChanged = true
			}
		}
		current, readErr := access(adapter.ID, nil)
		if readErr != nil {
			errs = append(errs, readErr)
			continue
		}
		if _, already := activeMap[adapter.ID]; !already && current {
			entry := forwardingGuardEntry{AdapterID: adapter.ID, Original: current}
			activeMap[adapter.ID] = entry
			activeEntries = append(activeEntries, entry)
			stateChanged = true
		}
		if stateChanged {
			state.setActive(activeEntries)
			if persistErr := persistForwardingGuardState(path, state); persistErr != nil {
				errs = append(errs, persistErr)
				continue
			}
			stateChanged = false
		}
		if current {
			disabled := false
			if _, setErr := access(adapter.ID, &disabled); setErr != nil {
				errs = append(errs, setErr)
				continue
			}
			actual, verifyErr := access(adapter.ID, nil)
			if verifyErr != nil {
				errs = append(errs, verifyErr)
				continue
			}
			if actual {
				errs = append(errs, fmt.Errorf("出口 IPv4 转发关闭后回读不一致（%s）", adapter.Name))
				continue
			}
			label := adapter.Name
			if label == "" {
				label = adapter.ID
			}
			logging.AppendRuntimeLog(root, fmt.Sprintf("出口保护：已关闭网卡 %s 的 IPv4 转发，原状态已备份", label))
		}
	}
	if stateChanged {
		state.setActive(activeEntries)
		if persistErr := persistForwardingGuardState(path, state); persistErr != nil {
			errs = append(errs, persistErr)
		}
	}
	return errors.Join(errs...)
}

// forwardingGuardTargetAdapters selects the physical adapters whose IPv4
// forwarding must be disabled to prevent Windows TUN outbound self-reentry
// (mihomo #3186) and IP_UNICAST_IF leakage onto another NIC.
func forwardingGuardTargetAdapters(settings AppSettings, scheme DesktopScheme, snapshot network.Snapshot, mode string) ([]network.Adapter, error) {
	if !settings.ProtectProxyEgress || settings.ProxyCoreDisabled {
		return nil, nil
	}
	scheme = resolveSchemeAdapters(scheme, snapshot)
	var adapters []network.Adapter
	add := func(id string) error {
		if id == "" {
			return nil
		}
		adapter, err := snapshot.Adapter(id)
		if err != nil {
			return err
		}
		if !isPhysicalForwardingAdapter(adapter) {
			return nil
		}
		for _, existing := range adapters {
			if existing.ID == adapter.ID {
				return nil
			}
		}
		adapters = append(adapters, adapter)
		return nil
	}
	switch mode {
	case "wifi":
		// In wifi mode FlClash binds interface-name directly to WLAN; WLAN must
		// have IPv4 forwarding disabled so DIRECT sockets do not re-enter TUN.
		// If the scheme is split and wired is still present, keep wired guarded
		// too so upstream recovery probes on wired do not escape onto WLAN.
		if err := add(scheme.WifiID); err != nil {
			return nil, err
		}
		if scheme.Mode == "split" {
			_ = add(scheme.WiredID)
		}
	case "wired":
		if err := add(scheme.WiredID); err != nil {
			return nil, err
		}
	default: // "split"
		if err := add(scheme.WiredID); err != nil {
			return nil, err
		}
		_ = add(scheme.WifiID)
	}
	return adapters, nil
}

func protectConfiguredEgress(root string, settings AppSettings, scheme DesktopScheme, snapshot network.Snapshot) error {
	return protectConfiguredEgressForMode(root, settings, scheme, snapshot, scheme.Mode)
}

func protectConfiguredEgressForMode(root string, settings AppSettings, scheme DesktopScheme, snapshot network.Snapshot, mode string) error {
	if err := requireNetworkResourceWriter(); err != nil {
		return err
	}
	if !settings.ProtectProxyEgress {
		return reconcileForwardingGuards(root, false, nil, physicalForwarding)
	}
	adapters, err := forwardingGuardTargetAdapters(settings, scheme, snapshot, mode)
	if err != nil {
		return err
	}
	if len(adapters) == 0 {
		return reconcileForwardingGuards(root, false, nil, physicalForwarding)
	}
	return reconcileForwardingGuards(root, true, adapters, physicalForwarding)
}
