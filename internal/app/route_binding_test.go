package app

import (
	"context"
	"errors"
	"net-router/internal/network"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRuleBindingRebuiltAdapter(t *testing.T) {
	for _, tc := range []struct {
		name, target string
		extra        []network.Adapter
		wantID       string
		wantWarning  string
	}{
		{"physical stale ID is not migrated", "Ethernet", nil, "", "目标网卡身份已变化"},
		{"VPN re-registration still requires reassociation", "OpenVPN", nil, "", "目标网卡身份已变化"},
		{"unique-name VPN does not heal a saved ID", "OpenVPN", []network.Adapter{{ID: "vpn2", Name: "OpenVPN Wintun", Kind: "Virtual", Up: true}}, "", "目标网卡身份已变化"},
		{"duplicate name cannot heal saved ID", "OpenVPN", []network.Adapter{{ID: "vpn2", Name: "OpenVPN", Kind: "Virtual", Up: true}}, "", "目标网卡身份已变化"},
		{"absent", "Removed adapter", nil, "", "目标网卡身份已变化"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := fixture()
			s.Adapters = append(s.Adapters, tc.extra...)
			rules := []RouteRule{{ID: "x", Match: "10.80.0.0/16", Kind: "ip", TargetID: "removed", TargetName: tc.target, Enabled: true}}
			resolved, warnings := ResolveRouteRules(s, rules, nil)
			if tc.wantID == "" {
				if len(resolved) != 0 || len(warnings) == 0 || rules[0].TargetID != "removed" || rules[0].TargetName != tc.target {
					t.Fatalf("rules=%v resolved=%v warnings=%v", rules, resolved, warnings)
				}
				if tc.wantWarning != "" && !strings.Contains(strings.Join(warnings, " "), tc.wantWarning) {
					t.Fatalf("warnings=%v want %q", warnings, tc.wantWarning)
				}
				return
			}
			if len(resolved) != 1 || len(warnings) != 0 || rules[0].TargetID != tc.wantID || rules[0].TargetName != tc.target || resolved[0].Rule.TargetID != tc.wantID {
				t.Fatalf("rules=%v resolved=%v warnings=%v", rules, resolved, warnings)
			}
		})
	}
}

func TestLegacyRuleBindingRequiresUniqueName(t *testing.T) {
	for _, duplicate := range []bool{false, true} {
		s := fixture()
		if duplicate {
			s.Adapters = append(s.Adapters, network.Adapter{ID: "vpn2", Name: "OpenVPN", Kind: "Virtual", Up: true})
		}
		rules := []RouteRule{{ID: "legacy", Match: "10.80.0.0/16", Kind: "ip", TargetName: "OpenVPN", Enabled: true}}
		resolved, warnings := ResolveRouteRules(s, rules, nil)
		if duplicate {
			if len(resolved) != 0 || rules[0].TargetID != "" || !strings.Contains(strings.Join(warnings, " "), "目标网卡名称不唯一") {
				t.Fatalf("ambiguous legacy binding changed: rules=%v resolved=%v warnings=%v", rules, resolved, warnings)
			}
		} else if len(resolved) != 1 || rules[0].TargetID != "vpn" || len(warnings) != 0 {
			t.Fatalf("unique legacy binding not upgraded: rules=%v resolved=%v warnings=%v", rules, resolved, warnings)
		}
	}
}

func TestRuleBackupAndDNSCache(t *testing.T) {
	s := network.Snapshot{Adapters: []network.Adapter{{ID: "vpn", Name: "VPN", Up: false}, {ID: "backup", Name: "Backup", Up: true}}}
	rules := []RouteRule{{ID: "x", Match: "db.example.com", Kind: "domain", TargetID: "vpn", TargetName: "VPN", Enabled: true, OfflinePolicy: OfflineBackup, FallbackID: "backup", FallbackName: "Backup", LastAddress: []string{"10.80.11.73/32"}}}
	resolved, warnings := ResolveRouteRules(s, rules, func(context.Context, string, string) ([]netip.Addr, error) { return nil, errors.New("DNS offline") })
	if len(resolved) != 1 || resolved[0].Rule.TargetID != "backup" || resolved[0].Prefixes[0] != "10.80.11.73/32" || len(warnings) != 2 {
		t.Fatalf("resolved=%v warnings=%v", resolved, warnings)
	}
	if rules[0].TargetID != "vpn" {
		t.Fatal("backup changed permanent binding")
	}
}

func TestRuleEmptyAnswerKeepsCachedAddress(t *testing.T) {
	s := fixture()
	rules := []RouteRule{{ID: "x", Match: "db.example.com", Kind: "domain", TargetID: "wired", TargetName: "Ethernet", Enabled: true, LastAddress: []string{"10.80.11.73/32"}}}
	resolved, warnings := ResolveRouteRules(s, rules, func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{}, nil
	})
	if len(resolved) != 1 || resolved[0].Prefixes[0] != "10.80.11.73/32" || rules[0].LastAddress[0] != "10.80.11.73/32" {
		t.Fatalf("resolved=%v rules=%v", resolved, rules)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "解析无结果") {
		t.Fatalf("warnings=%v", warnings)
	}
}

func TestRuleResolutionSharesLookup(t *testing.T) {
	s := network.Snapshot{Adapters: []network.Adapter{{ID: "vpn", Name: "VPN", Up: true}}}
	r := RouteRule{Match: "db.example.com", Kind: "domain", TargetID: "vpn", TargetName: "VPN", Enabled: true}
	var calls atomic.Int32
	resolved, _ := ResolveRouteRules(s, []RouteRule{r, r}, func(context.Context, string, string) ([]netip.Addr, error) {
		calls.Add(1)
		return []netip.Addr{netip.MustParseAddr("10.80.11.73")}, nil
	})
	if calls.Load() != 1 || len(resolved) != 2 {
		t.Fatalf("calls=%d resolved=%v", calls.Load(), resolved)
	}
}
