package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net-router/internal/network"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// stubSystemDNS keeps the OS resolver probe deterministic: tests must never
// depend on the host's real DNS answers.
func stubSystemDNS(t *testing.T, answer func(domain string) ([]netip.Addr, error)) {
	t.Helper()
	previous := lookupSystemDomain
	lookupSystemDomain = answer
	t.Cleanup(func() { lookupSystemDomain = previous })
}

func unavailableDNS(string) ([]netip.Addr, error) {
	return nil, errors.New("no such host")
}

func TestApplyDNSVerificationWithoutConfigDNS(t *testing.T) {
	stubSystemDNS(t, unavailableDNS)
	for _, answer := range []string{"198.18.5.193", "", "10.20.30.40"} {
		t.Run("answer="+answer, func(t *testing.T) {
			raw := []byte("rules: ['MATCH,DIRECT']\nx-net-router-domain-rules: [db.example.com]\ndns:\n  enhanced-mode: fake-ip\n  fake-ip-filter: ['+.db.example.com']\n")
			puts := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/rules":
					fmt.Fprint(w, `{"rules":[{"type":"Match","proxy":"DIRECT"}]}`)
				case "/proxies":
					fmt.Fprint(w, `{"proxies":{}}`)
				case "/configs":
					if r.Method == http.MethodPut {
						puts++
						w.WriteHeader(204)
					} else {
						fmt.Fprint(w, `{"tun":{}}`)
					}
				case "/dns/query":
					fmt.Fprintf(w, `{"Answer":[{"data":%q}]}`, answer)
				default:
					w.WriteHeader(204)
				}
			}))
			defer server.Close()
			path := filepath.Join(t.TempDir(), "applied.json")
			err := applyFlClashRuntimeWithState(server.Client(), flClashController{baseURL: server.URL}, raw, path, "split", true)
			if puts != 1 {
				t.Fatalf("PUT count=%d", puts)
			}
			if answer != "198.18.5.193" {
				if err != nil {
					t.Fatal(err)
				}
				if _, err = os.Stat(path); err != nil {
					t.Fatal(err)
				}
			} else {
				if err == nil || !strings.Contains(err.Error(), "DNS") {
					t.Fatalf("unverified DNS accepted: %v", err)
				}
				if _, err = os.Stat(path); !os.IsNotExist(err) {
					t.Fatal("unverified hash persisted")
				}
				// Even a hash from an older version must not bypass the DNS gate.
				sum := sha256.Sum256(raw)
				if err = saveFlClashAppliedRuntime(path, "split", hex.EncodeToString(sum[:])); err != nil {
					t.Fatal(err)
				}
				err = applyFlClashRuntimeWithState(server.Client(), flClashController{baseURL: server.URL}, raw, path, "split", false)
				if err == nil || puts != 2 {
					t.Fatalf("stale hash bypassed DNS: puts=%d err=%v", puts, err)
				}
			}
		})
	}
}

func TestDNSGateReloadsStaleHashAndThenSkipsHealthyRuntime(t *testing.T) {
	stubSystemDNS(t, unavailableDNS)
	raw := []byte("rules: ['MATCH,DIRECT']\nx-net-router-domain-rules: [db.example.com]\n")
	puts, flushes := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rules":
			fmt.Fprint(w, `{"rules":[{"type":"Match","proxy":"DIRECT"}]}`)
		case "/proxies":
			fmt.Fprint(w, `{"proxies":{}}`)
		case "/configs":
			if r.Method == http.MethodPut {
				puts++
				w.WriteHeader(204)
			} else {
				fmt.Fprint(w, `{"tun":{}}`)
			}
		case "/dns/query":
			address := "198.18.5.193"
			if puts > 0 {
				address = "10.20.30.40"
			}
			fmt.Fprintf(w, `{"Answer":[{"data":%q}]}`, address)
		case "/cache/dns/flush", "/cache/fakeip/flush":
			flushes++
			w.WriteHeader(204)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "applied.json")
	sum := sha256.Sum256(raw)
	if err := saveFlClashAppliedRuntime(path, "split", hex.EncodeToString(sum[:])); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		before, beforeFlushes := puts, flushes
		if err := applyFlClashRuntimeWithState(server.Client(), flClashController{baseURL: server.URL}, raw, path, "split", false); err != nil {
			t.Fatal(err)
		}
		// A reload must invalidate the kernel cache it just replaced: round one
		// flushes once after the fake answer and again after the PUT, while a
		// runtime that already matches and answers with real addresses must not
		// flush at all.
		wantPuts, wantFlushes := 1, 4
		if i == 1 {
			wantPuts, wantFlushes = 0, 0
		}
		if puts-before != wantPuts || flushes-beforeFlushes != wantFlushes {
			t.Fatalf("round %d: PUT=%d flush=%d, want PUT=%d flush=%d", i+1, puts-before, flushes-beforeFlushes, wantPuts, wantFlushes)
		}
	}
	if puts != 1 || flushes != 4 {
		t.Fatalf("reload not idempotent: PUT=%d flush=%d", puts, flushes)
	}
}

func TestDNSGateRejectsIneffectiveTunPatch(t *testing.T) {
	oldTimeout, oldPoll := flClashRuntimeVerifyTimeout, flClashRuntimeVerifyPoll
	flClashRuntimeVerifyTimeout, flClashRuntimeVerifyPoll = 20*time.Millisecond, time.Millisecond
	t.Cleanup(func() { flClashRuntimeVerifyTimeout, flClashRuntimeVerifyPoll = oldTimeout, oldPoll })
	patches := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rules":
			fmt.Fprint(w, `{"rules":[{"type":"Match","proxy":"DIRECT"}]}`)
		case "/configs":
			if r.Method == http.MethodGet {
				fmt.Fprint(w, `{"tun":{"enable":false}}`)
			} else {
				if r.Method == http.MethodPatch {
					patches++
				}
				w.WriteHeader(204)
			}
		default:
			fmt.Fprint(w, `{}`)
		}
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "applied.json")
	err := applyFlClashRuntimeWithState(server.Client(), flClashController{baseURL: server.URL}, []byte("rules: ['MATCH,DIRECT']\ntun:\n  enable: true\nx-net-router-domain-rules: [db.example.com]\n"), path, "split", true)
	if err == nil || patches != 1 {
		t.Fatalf("ineffective PATCH accepted: patches=%d err=%v", patches, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("unverified state saved")
	}
}

func TestResolveRouteRulesKeepsRealCacheWhenControllerStillReturnsFake(t *testing.T) {
	rules := []RouteRule{{
		ID: "mysql", Match: "mysql.example.com", Kind: "domain", TargetID: "vpn", TargetName: "OpenVPN",
		DNS: "10.0.0.53", Enabled: true, LastAddress: []string{"10.80.11.73/32"},
	}}
	lookup := func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("198.18.5.193")}, nil
	}
	resolved, warnings := ResolveRouteRules(fixture(), rules, lookup)
	if len(resolved) != 0 {
		t.Fatalf("fake answer resolved: %+v", resolved)
	}
	if len(rules[0].LastAddress) != 1 || rules[0].LastAddress[0] != "10.80.11.73/32" {
		t.Fatalf("valid cache was overwritten by an empty result: %v", rules[0].LastAddress)
	}
	joined := strings.Join(warnings, "\n")
	if !strings.Contains(joined, "返回 fake-IP") || !strings.Contains(joined, "没有可用的 IPv4 地址") {
		t.Fatalf("missing actionable warning: %v", warnings)
	}
}

func TestDNSGateRequiresFakeIPStoreFlushAfterProfileReload(t *testing.T) {
	stubSystemDNS(t, unavailableDNS)
	puts, fakeIPFlushes := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rules":
			fmt.Fprint(w, `{"rules":[{"type":"Match","proxy":"DIRECT"}]}`)
		case "/proxies":
			fmt.Fprint(w, `{"proxies":{}}`)
		case "/configs":
			if r.Method == http.MethodPut {
				puts++
				w.WriteHeader(204)
			} else {
				fmt.Fprint(w, `{"tun":{}}`)
			}
		case "/cache/fakeip/flush":
			fakeIPFlushes++
			w.WriteHeader(204)
		case "/cache/dns/flush":
			w.WriteHeader(204)
		case "/dns/query":
			// The DNS cache alone is not enough: store-fake-ip keeps the
			// domain -> fake-IP lease until the fake-IP store is flushed too.
			if puts > 0 && fakeIPFlushes > 0 {
				fmt.Fprint(w, `{"Answer":[{"data":"10.80.11.73"}]}`)
			} else {
				fmt.Fprint(w, `{"Answer":[{"data":"198.18.5.193"}]}`)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "applied.json")
	raw := []byte("rules: ['MATCH,DIRECT']\nx-net-router-domain-rules: [db.example.com]\n")
	if err := applyFlClashRuntimeWithState(server.Client(), flClashController{baseURL: server.URL}, raw, path, "split", true); err != nil {
		t.Fatal(err)
	}
	if fakeIPFlushes != 1 {
		t.Fatalf("fake-IP store was not flushed: %d", fakeIPFlushes)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("verified runtime was not recorded: %v", err)
	}
}

func TestNormalizeFakeIPRanges(t *testing.T) {
	ranges, err := normalizeFakeIPRanges([]string{"198.18.0.1/16", "100.64.0.0/10", "198.18.0.0/16"})
	if err != nil {
		t.Fatal(err)
	}
	if len(ranges) != 2 || ranges[0].String() != "100.64.0.0/10" || ranges[1].String() != "198.18.0.0/16" {
		t.Fatalf("ranges=%v", ranges)
	}
	for _, invalid := range []string{"not-an-ip", "10.0.0.0/33", "0.0.0.0/0", "2001:db8::/32"} {
		if _, err := normalizeFakeIPRanges([]string{invalid}); err == nil {
			t.Fatalf("accepted %s", invalid)
		}
	}
}

func TestResolveRouteRulesRejectsFakeAnswersAndKeepsPartialSuccess(t *testing.T) {
	rules := []RouteRule{
		{ID: "mysql", Match: "mysql.example.com", Kind: "domain", TargetID: "vpn", TargetName: "OpenVPN", DNS: "10.0.0.53", Enabled: true},
		{ID: "svc", Match: "svc.example.com", Kind: "domain", TargetID: "vpn", TargetName: "OpenVPN", DNS: "10.0.0.53", Enabled: true},
	}
	lookup := func(_ context.Context, domain, _ string) ([]netip.Addr, error) {
		switch domain {
		case "mysql.example.com":
			return []netip.Addr{netip.MustParseAddr("198.18.5.193")}, nil
		case "svc.example.com":
			return []netip.Addr{netip.MustParseAddr("198.18.5.194"), netip.MustParseAddr("10.80.11.73")}, nil
		}
		return nil, errors.New("unexpected domain")
	}
	resolved, warnings := ResolveRouteRules(fixture(), rules, lookup)
	if len(resolved) != 1 || resolved[0].Rule.ID != "svc" {
		t.Fatalf("resolved=%+v", resolved)
	}
	if len(resolved[0].Prefixes) != 1 || resolved[0].Prefixes[0] != "10.80.11.73/32" {
		t.Fatalf("prefixes=%v", resolved[0].Prefixes)
	}
	if len(rules[0].LastAddress) != 0 || len(rules[1].LastAddress) != 1 {
		t.Fatalf("cache not sanitized: %+v", rules)
	}
	joined := strings.Join(warnings, "\n")
	if !strings.Contains(joined, "198.18.5.193") || !strings.Contains(joined, "已忽略") {
		t.Fatalf("warnings=%v", warnings)
	}
}

func TestResolveRouteRulesSanitizesCachedFallbackWithoutLosingValidEntries(t *testing.T) {
	rules := []RouteRule{{
		ID: "mysql", Match: "mysql.example.com", Kind: "domain", TargetID: "vpn", TargetName: "OpenVPN",
		DNS: "10.0.0.53", Enabled: true, LastAddress: []string{"198.18.5.193/32", "10.80.11.73/32"},
	}}
	lookup := func(context.Context, string, string) ([]netip.Addr, error) {
		return nil, errors.New("dns unavailable")
	}
	resolved, warnings := ResolveRouteRules(fixture(), rules, lookup)
	if len(resolved) != 1 || len(resolved[0].Prefixes) != 1 || resolved[0].Prefixes[0] != "10.80.11.73/32" {
		t.Fatalf("resolved=%+v", resolved)
	}
	if len(rules[0].LastAddress) != 1 || rules[0].LastAddress[0] != "10.80.11.73/32" {
		t.Fatalf("cache=%v", rules[0].LastAddress)
	}
	joined := strings.Join(warnings, "\n")
	if !strings.Contains(joined, "已从缓存清除 fake-IP") || !strings.Contains(joined, "解析失败") {
		t.Fatalf("warnings=%v", warnings)
	}
}

func TestResolveRouteRulesClearsFakeOnlyCache(t *testing.T) {
	rules := []RouteRule{{
		ID: "mysql", Match: "mysql.example.com", Kind: "domain", TargetID: "vpn", TargetName: "OpenVPN",
		DNS: "10.0.0.53", Enabled: true, LastAddress: []string{"198.18.3.239/32"},
	}}
	lookup := func(context.Context, string, string) ([]netip.Addr, error) {
		return nil, errors.New("dns unavailable")
	}
	resolved, warnings := ResolveRouteRules(fixture(), rules, lookup)
	if len(resolved) != 0 || len(rules[0].LastAddress) != 0 {
		t.Fatalf("resolved=%+v cache=%v", resolved, rules[0].LastAddress)
	}
	if !strings.Contains(strings.Join(warnings, "\n"), "已排除 fake-IP") {
		t.Fatalf("warnings=%v", warnings)
	}
}

func TestResolveRouteRulesHonorsConfiguredFakeRanges(t *testing.T) {
	rules := []RouteRule{{ID: "svc", Match: "svc.example.com", Kind: "domain", TargetID: "vpn", TargetName: "OpenVPN", DNS: "10.0.0.53", Enabled: true}}
	lookup := func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("100.64.1.2")}, nil
	}
	resolved, _ := ResolveRouteRulesWithOptions(fixture(), rules, lookup, RouteResolutionOptions{FakeIPRanges: []string{"100.64.0.0/10"}})
	if len(resolved) != 0 {
		t.Fatalf("custom fake range accepted: %+v", resolved)
	}
}

func TestSyncRulesFromFlClashKeepsValidCacheWhenControllerReturnsInvalidAddress(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/dns/query") {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, `{"Answer":[{"data":"0.0.0.0"},{"data":"127.0.0.1"}]}`)
	}))
	defer server.Close()
	rules := []RouteRule{{
		ID: "mysql", Match: "mysql.example.com", Kind: "domain", TargetID: "vpn", TargetName: "OpenVPN",
		DNS: "10.0.0.53", Enabled: true, LastAddress: []string{"10.80.11.73/32"},
	}}
	ranges, _ := effectiveFakeIPRanges(nil)
	warnings, fakeDomains, err := syncRulesFromFlClash(server.Client(), flClashController{baseURL: server.URL}, fixture(), rules, ranges)
	if err != nil {
		t.Fatal(err)
	}
	if len(fakeDomains) != 0 {
		t.Fatalf("invalid addresses were classified as fake: %v", fakeDomains)
	}
	if len(rules[0].LastAddress) != 1 || rules[0].LastAddress[0] != "10.80.11.73/32" {
		t.Fatalf("valid cache was replaced by an invalid answer: %v", rules[0].LastAddress)
	}
	if !strings.Contains(strings.Join(warnings, "\n"), "无效地址") {
		t.Fatalf("missing invalid-address warning: %v", warnings)
	}
	lookup := func(context.Context, string, string) ([]netip.Addr, error) {
		return nil, errors.New("dns unavailable")
	}
	resolved, _ := ResolveRouteRules(fixture(), rules, lookup)
	if len(resolved) != 1 || len(resolved[0].Prefixes) != 1 || resolved[0].Prefixes[0] != "10.80.11.73/32" {
		t.Fatalf("invalid controller answer polluted the route fallback: %+v", resolved)
	}
}

func TestSyncRulesFromFlClashUsesReloadedDNSForNewAndCachedDomains(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/dns/query") {
			http.NotFound(w, r)
			return
		}
		switch r.URL.Query().Get("name") {
		case "cached.example.com":
			fmt.Fprint(w, `{"Answer":[{"data":"198.18.5.193"}]}`)
		case "fakeonly.example.com":
			fmt.Fprint(w, `{"Answer":[{"data":"198.18.3.249"}]}`)
		case "new.example.com":
			fmt.Fprint(w, `{"Answer":[{"data":"203.0.113.10"},{"data":"203.0.113.11"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	controller := flClashController{baseURL: server.URL}
	rules := []RouteRule{
		{ID: "cached", Match: "cached.example.com", Kind: "domain", TargetID: "vpn", TargetName: "OpenVPN", DNS: "10.0.0.53", Enabled: true, LastAddress: []string{"10.80.11.73/32"}},
		{ID: "new", Match: "new.example.com", Kind: "domain", TargetID: "vpn", TargetName: "OpenVPN", DNS: "10.0.0.53", Enabled: true},
		{ID: "fakeonly", Match: "fakeonly.example.com", Kind: "domain", TargetID: "vpn", TargetName: "OpenVPN", DNS: "10.0.0.53", Enabled: true, LastAddress: []string{"198.18.3.249/32"}},
	}
	ranges, _ := effectiveFakeIPRanges(nil)
	warnings, fakeDomains, err := syncRulesFromFlClash(server.Client(), controller, fixture(), rules, ranges)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(fakeDomains, ",")
	if !strings.Contains(joined, "fakeonly.example.com") || !strings.Contains(joined, "cached.example.com") {
		t.Fatalf("fake domains=%v", fakeDomains)
	}
	if len(rules[0].LastAddress) != 1 || rules[0].LastAddress[0] != "10.80.11.73/32" {
		t.Fatalf("valid fallback cache lost or polluted: %v", rules[0].LastAddress)
	}
	if len(rules[1].LastAddress) != 2 || rules[1].LastAddress[0] != "203.0.113.10/32" || rules[1].LastAddress[1] != "203.0.113.11/32" {
		t.Fatalf("new domain cache=%v", rules[1].LastAddress)
	}
	if len(rules[2].LastAddress) != 0 {
		t.Fatalf("fake-only cache kept: %v", rules[2].LastAddress)
	}
	if !strings.Contains(strings.Join(warnings, "\n"), "cached.example.com：FlClash DNS 仍返回 fake-IP") {
		t.Fatalf("warnings=%v", warnings)
	}
}

func TestRouteGatewayForVirtualAdapterDerivesKnownPeerForPublicTarget(t *testing.T) {
	destination := netip.MustParsePrefix("203.0.113.10/32")
	adapter := fixture().Adapters[2]
	hop, err := routeGatewayForPrefix(fixture(), adapter, destination)
	if err != nil || hop != "10.7.0.1" {
		t.Fatalf("hop=%s err=%v", hop, err)
	}

	physical := networkAdapterWithoutDefaultRoute()
	if _, err = routeGatewayForPrefix(physical, physical.Adapters[0], destination); err == nil {
		t.Fatal("physical adapter derived an unrelated gateway")
	}

	ambiguous := fixture()
	ambiguous.Routes = append(ambiguous.Routes, networkRoute("vpn", "10.32.0.0/16", "10.7.0.2"))
	if _, err = routeGatewayForPrefix(ambiguous, ambiguous.Adapters[2], destination); err == nil {
		t.Fatal("multiple virtual peers accepted")
	}
}

func networkAdapterWithoutDefaultRoute() network.Snapshot {
	snapshot := fixture()
	routes := snapshot.Routes[:0]
	for _, route := range snapshot.Routes {
		if route.Prefix != "0.0.0.0/0" {
			routes = append(routes, route)
		}
	}
	snapshot.Routes = routes
	return snapshot
}

func networkRoute(interfaceID, prefix, nextHop string) network.Route {
	return network.Route{InterfaceID: interfaceID, Prefix: prefix, NextHop: nextHop}
}
