package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"net-router/internal/logging"
	"net-router/internal/network"
	"net-router/internal/storage"
)

const ipv6EgressGuardFileName = "ipv6-egress-guard-state.json"

type ipv6GuardRoute struct {
	InterfaceID string
	Prefix      string
	NextHop     string
	Metric      uint32
}

func (r ipv6GuardRoute) route() network.Route {
	return network.Route{InterfaceID: r.InterfaceID, Prefix: r.Prefix, NextHop: r.NextHop, Metric: r.Metric}
}

type ipv6EgressGuardState struct {
	Version    int
	AdapterIDs []string
	Routes     []ipv6GuardRoute
}

type ipv6EgressGuardOps struct {
	List   func() ([]network.Route, error)
	Add    func(network.Route) error
	Delete func(network.Route) error
}

func protectIPv6Egress(root string, settings AppSettings, mode string, scheme DesktopScheme, snapshot network.Snapshot) error {
	if !snapshot.Elevated {
		return nil
	}
	enabled := settings.BlockIPv6Egress && mode == "split" && profileConfigured(scheme)
	var adapterIDs []string
	if enabled {
		adapterIDs = []string{scheme.WiredID, scheme.WifiID}
	}
	return reconcileIPv6EgressGuard(root, enabled, adapterIDs, windowsIPv6EgressOps())
}

func windowsIPv6EgressOps() ipv6EgressGuardOps {
	windows := network.WindowsNetwork{}
	return ipv6EgressGuardOps{
		List: func() ([]network.Route, error) {
			current, err := windows.Snapshot()
			if err != nil {
				return nil, err
			}
			return current.IPv6Routes, nil
		},
		Add:    windows.AddRoute,
		Delete: windows.DeleteRoute,
	}
}

func reconcileIPv6EgressGuard(root string, enabled bool, adapterIDs []string, ops ipv6EgressGuardOps) error {
	path := filepath.Join(root, ipv6EgressGuardFileName)
	state, exists, err := loadIPv6EgressGuardState(path)
	if err != nil {
		return err
	}
	ids := normalizeAdapterIDs(adapterIDs)
	if exists && (!enabled || !sameAdapterIDs(state.AdapterIDs, ids)) {
		if err = restoreIPv6EgressRoutes(state, ops); err != nil {
			return err
		}
		if err = os.Remove(path); err != nil {
			return err
		}
		exists = false
	}
	if !enabled {
		return nil
	}
	if len(ids) == 0 {
		return errors.New("IPv6 出口保护需要已选择的有线和无线网卡")
	}
	current, err := ops.List()
	if err != nil {
		return err
	}
	defaults := ipv6DefaultRoutes(current, ids)
	if len(defaults) == 0 {
		return nil
	}
	if !exists {
		state = ipv6EgressGuardState{Version: 1, AdapterIDs: ids, Routes: ipv6GuardRoutes(defaults)}
		if err = saveIPv6EgressGuardState(path, state); err != nil {
			return err
		}
	}
	return removeIPv6Defaults(root, ids, defaults, ops)
}

func removeIPv6Defaults(root string, adapterIDs []string, defaults []network.Route, ops ipv6EgressGuardOps) error {
	for _, route := range defaults {
		if err := ops.Delete(route); err != nil {
			return fmt.Errorf("移除 IPv6 默认路由失败：%w", err)
		}
	}
	remaining, err := ops.List()
	if err != nil {
		return err
	}
	if len(ipv6DefaultRoutes(remaining, adapterIDs)) > 0 {
		return errors.New("IPv6 默认路由移除后仍然存在，请刷新核对")
	}
	logging.AppendRuntimeLog(root, "IPv6 出口保护：已移除物理网卡的 IPv6 默认路由，原状态已备份")
	return nil
}

func restoreIPv6EgressRoutes(state ipv6EgressGuardState, ops ipv6EgressGuardOps) error {
	current, err := ops.List()
	if err != nil {
		return err
	}
	present := map[string]bool{}
	for _, route := range current {
		present[route.Key()] = true
	}
	for _, saved := range state.Routes {
		route := saved.route()
		if present[route.Key()] {
			continue
		}
		if err = ops.Add(route); err != nil {
			return fmt.Errorf("恢复 IPv6 默认路由失败：%w", err)
		}
	}
	return nil
}

func ipv6DefaultRoutes(routes []network.Route, adapterIDs []string) []network.Route {
	allowed := map[string]bool{}
	for _, id := range adapterIDs {
		allowed[id] = true
	}
	out := make([]network.Route, 0, len(routes))
	for _, route := range routes {
		if !allowed[route.InterfaceID] {
			continue
		}
		prefix, err := netip.ParsePrefix(route.Prefix)
		if err != nil || !prefix.Addr().Is6() || prefix.Bits() != 0 {
			continue
		}
		out = append(out, route)
	}
	return out
}

func ipv6GuardRoutes(routes []network.Route) []ipv6GuardRoute {
	out := make([]ipv6GuardRoute, 0, len(routes))
	for _, route := range routes {
		out = append(out, ipv6GuardRoute{
			InterfaceID: route.InterfaceID,
			Prefix:      route.Prefix,
			NextHop:     route.NextHop,
			Metric:      route.Metric,
		})
	}
	return out
}

func normalizeAdapterIDs(adapterIDs []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(adapterIDs))
	for _, id := range adapterIDs {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func sameAdapterIDs(left, right []string) bool {
	a, b := normalizeAdapterIDs(left), normalizeAdapterIDs(right)
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func loadIPv6EgressGuardState(path string) (ipv6EgressGuardState, bool, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return ipv6EgressGuardState{}, false, nil
	}
	if err != nil {
		return ipv6EgressGuardState{}, false, err
	}
	var state ipv6EgressGuardState
	if err = json.Unmarshal(raw, &state); err != nil || state.Version != 1 || len(state.AdapterIDs) == 0 {
		return ipv6EgressGuardState{}, false, errors.New("IPv6 出口保护恢复记录损坏")
	}
	for _, route := range state.Routes {
		prefix, prefixErr := netip.ParsePrefix(route.Prefix)
		if prefixErr != nil || !prefix.Addr().Is6() || prefix.Bits() != 0 || route.InterfaceID == "" {
			return ipv6EgressGuardState{}, false, errors.New("IPv6 出口保护恢复记录损坏")
		}
	}
	return state, true, nil
}

func saveIPv6EgressGuardState(path string, state ipv6EgressGuardState) error {
	body, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	return storage.WritePrivateFileAtomic(path, body)
}
