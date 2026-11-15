package app

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRefreshRuleResolutionUsesVerifiedAnswer(t *testing.T) {
	var queries atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/dns/query" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if queries.Add(1) == 1 {
			fmt.Fprint(w, `{"Answer":[{"data":"10.20.30.40"}]}`)
		} else {
			fmt.Fprint(w, `{"Answer":[{"data":"198.18.7.7"}]}`)
		}
	}))
	defer server.Close()
	root := t.TempDir()
	store := AppSettingsStore{Root: root}
	settings, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	settings.ControllerURL = server.URL
	settings.ControllerSecret = "test"
	if err := store.Save(settings); err != nil {
		t.Fatal(err)
	}
	rules := []RouteRule{{ID: "db", Enabled: true, Kind: "domain", Match: "db.example.com", TargetID: "vpn", TargetName: "OpenVPN", DNS: "10.0.0.53"}}
	resolved, warnings, err := refreshRuleResolutionAfterReload(root, fixture(), rules, "split", nil)
	if err != nil {
		t.Fatalf("refresh failed: %v; warnings=%v", err, warnings)
	}
	if queries.Load() != 1 {
		t.Fatalf("queried DNS %d times; expected one verified answer", queries.Load())
	}
	if len(resolved) != 1 || len(resolved[0].Prefixes) != 1 || resolved[0].Prefixes[0] != "10.20.30.40/32" {
		t.Fatalf("verified route lost: %+v", resolved)
	}
}

func TestControllerFailuresRemainVisibleWithSystemAnswers(t *testing.T) {
	stubSystemDNS(t, func(string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.20.30.40")}, nil
	})
	for _, allFail := range []bool{true, false} {
		t.Run(fmt.Sprintf("allFail=%t", allFail), func(t *testing.T) {
			var failedQueries atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if allFail || r.URL.Query().Get("name") == "broken.example.com" {
					failedQueries.Add(1)
					http.Error(w, "upstream unavailable", http.StatusInternalServerError)
					return
				}
				fmt.Fprint(w, `{"Answer":[{"data":"10.20.30.40"}]}`)
			}))
			defer server.Close()
			expected := flClashExpectedRuntime{DomainRules: []string{"broken.example.com", "healthy.example.com"}}
			warnings, err := verifyFlClashDomainDNS(server.Client(), flClashController{baseURL: server.URL}, expected, nil, true)
			if allFail && !errors.Is(err, errFlClashDNSVerification) {
				t.Fatalf("system cache masked all controller failures: %v", err)
			}
			if !allFail && err != nil {
				t.Fatalf("one failed domain must remain warning-only: %v", err)
			}
			wantQueries := int32(2)
			if allFail {
				wantQueries = 4
			}
			if failedQueries.Load() != wantQueries || len(warnings) == 0 {
				t.Fatalf("failed queries=%d want=%d warnings=%v", failedQueries.Load(), wantQueries, warnings)
			}
		})
	}
}

func TestDNSWatchdogDetectsSystemFakeEvenWhenControllerIsReal(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"Answer":[{"data":"10.20.30.40"}]}`)
	}))
	defer server.Close()
	root := t.TempDir()
	store := AppSettingsStore{Root: root}
	settings, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	settings.ControllerURL = server.URL
	settings.ControllerSecret = "test"
	if err := store.Save(settings); err != nil {
		t.Fatal(err)
	}
	stubSystemDNS(t, func(string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("198.18.7.7")}, nil
	})
	if !flClashDomainDNSStale(root, "split", []RouteRule{{Enabled: true, Kind: "domain", Match: "db.example.com"}}) {
		t.Fatal("watchdog missed fake answer on the application DNS path")
	}
}

func TestControllerDNSVerificationUsesSettingsFakeRanges(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"Answer":[{"data":"100.64.1.2"}]}`)
	}))
	defer server.Close()
	expected := flClashExpectedRuntime{DomainRules: []string{"db.example.com"}}
	// The generated profile has no fake-ip-range; the custom settings range is
	// the only source that can classify this answer as fake.
	if _, err := verifyFlClashDomainDNS(server.Client(), flClashController{baseURL: server.URL}, expected, nil, false); err != nil {
		t.Fatalf("answer outside all known fake ranges must be accepted: %v", err)
	}
	if _, err := verifyFlClashDomainDNS(server.Client(), flClashController{baseURL: server.URL}, expected, []string{"100.64.0.0/10"}, false); err == nil || !strings.Contains(err.Error(), "FlClash DNS 未生效") {
		t.Fatalf("settings fake range was not applied to controller verification: %v", err)
	}
}

func TestDNSWatchdogTreatsTransientFakeAsClean(t *testing.T) {
	flushes := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dns/query":
			fmt.Fprint(w, `{"Answer":[{"data":"10.20.30.40"}]}`)
		case "/cache/dns/flush", "/cache/fakeip/flush":
			flushes++
			w.WriteHeader(204)
		default:
			w.WriteHeader(204)
		}
	}))
	defer server.Close()
	root := t.TempDir()
	store := AppSettingsStore{Root: root}
	settings, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	settings.ControllerURL = server.URL
	settings.ControllerSecret = "test"
	if err := store.Save(settings); err != nil {
		t.Fatal(err)
	}
	lookups := 0
	stubSystemDNS(t, func(string) ([]netip.Addr, error) {
		lookups++
		if lookups == 1 {
			return []netip.Addr{netip.MustParseAddr("198.18.7.7")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("10.20.30.40")}, nil
	})
	if flClashDomainDNSStale(root, "split", []RouteRule{{Enabled: true, Kind: "domain", Match: "db.example.com"}}) {
		t.Fatal("one-second fake transient triggered a full reload")
	}
	if flushes != 2 {
		t.Fatalf("transient probe did not clear both core caches: %d", flushes)
	}
}

func TestDNSGateDefersSystemProbeUntilRoutesArePublished(t *testing.T) {
	raw := []byte("rules: ['MATCH,DIRECT']\nx-net-router-domain-rules: [db.example.com]\n")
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
				return
			}
			fmt.Fprint(w, `{"tun":{"enable":true}}`)
		case "/dns/query":
			fmt.Fprint(w, `{"Answer":[{"data":"10.20.30.40"}]}`)
		default:
			w.WriteHeader(204)
		}
	}))
	defer server.Close()
	systemLookups := 0
	stubSystemDNS(t, func(string) ([]netip.Addr, error) {
		systemLookups++
		return []netip.Addr{netip.MustParseAddr("198.18.7.7")}, nil
	})
	path := filepath.Join(t.TempDir(), flClashAppliedRuntimeFileName)
	root := filepath.Dir(path)
	if err := os.WriteFile(filepath.Join(root, "split"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	store := AppSettingsStore{Root: root}
	settings, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	settings.ControllerURL = server.URL
	if err = store.Save(settings); err != nil {
		t.Fatal(err)
	}
	if err := applyFlClashRuntimeWithStateDNSMode(server.Client(), flClashController{baseURL: server.URL}, raw, path, "split", true, true); err != nil {
		t.Fatalf("runtime apply failed: %v", err)
	}
	if puts != 1 {
		t.Fatalf("PUT count=%d", puts)
	}
	if systemLookups != 0 {
		t.Fatalf("OS DNS was probed %d times before routes were published", systemLookups)
	}
	// A deferred transaction must not persist a success checkpoint before the
	// OS probe: a failed publication has to roll back without a saved hash.
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("deferred apply persisted a hash before publication: %v", err)
	}
	rules := []RouteRule{{Enabled: true, Kind: "domain", Match: "db.example.com"}}
	if _, err := completeDeferredFlClashDNS(filepath.Dir(path), "split", rules, nil); err == nil || !strings.Contains(err.Error(), "fake-IP") {
		t.Fatalf("system fake answer accepted after publication: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("failed deferred gate persisted a success hash: %v", err)
	}
	stubSystemDNS(t, func(string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.20.30.40")}, nil
	})
	if _, err := completeDeferredFlClashDNS(filepath.Dir(path), "split", rules, []string{"100.64.0.0/10"}); err != nil {
		t.Fatalf("healthy deferred probe failed: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("successful deferred gate did not persist its hash: %v", err)
	}
}

func TestStandaloneDNSGateStillVerifiesSystemBeforeSaving(t *testing.T) {
	raw := []byte("rules: ['MATCH,DIRECT']\nx-net-router-domain-rules: [db.example.com]\n")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rules":
			fmt.Fprint(w, `{"rules":[{"type":"Match","proxy":"DIRECT"}]}`)
		case "/proxies":
			fmt.Fprint(w, `{"proxies":{}}`)
		case "/configs":
			if r.Method == http.MethodPut {
				w.WriteHeader(204)
				return
			}
			fmt.Fprint(w, `{"tun":{"enable":true}}`)
		case "/dns/query":
			fmt.Fprint(w, `{"Answer":[{"data":"10.20.30.40"}]}`)
		default:
			w.WriteHeader(204)
		}
	}))
	defer server.Close()
	stubSystemDNS(t, func(string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("198.18.7.7")}, nil
	})
	path := filepath.Join(t.TempDir(), "applied.json")
	err := applyFlClashRuntimeWithState(server.Client(), flClashController{baseURL: server.URL}, raw, path, "split", true)
	if err == nil || !strings.Contains(err.Error(), "fake-IP") {
		t.Fatalf("standalone apply accepted a system fake answer: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("standalone apply persisted a hash despite a failed OS gate")
	}
}

func TestSystemDNSVerificationUsesSettingsFakeRanges(t *testing.T) {
	stubSystemDNS(t, func(string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("100.64.1.2")}, nil
	})
	// The generated config only carries its own fake-ip-range (or none); the
	// custom settings range must still be enforced on the OS path.
	ranges := []string{"100.64.0.0/10"}
	if _, err := verifySystemRuleDomains([]RouteRule{{Enabled: true, Kind: "domain", Match: "db.example.com"}}, ranges); err == nil || !strings.Contains(err.Error(), "fake-IP") {
		t.Fatalf("custom fake range was not applied to the system probe: %v", err)
	}
}

func TestDeferredDNSVerificationIsFatalNotWarning(t *testing.T) {
	raw := []byte("rules: ['MATCH,DIRECT']\nx-net-router-domain-rules: [db.example.com]\n")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rules":
			fmt.Fprint(w, `{"rules":[{"type":"Match","proxy":"DIRECT"}]}`)
		case "/proxies":
			fmt.Fprint(w, `{"proxies":{}}`)
		case "/configs":
			if r.Method == http.MethodPut {
				w.WriteHeader(204)
				return
			}
			fmt.Fprint(w, `{"tun":{"enable":true}}`)
		case "/dns/query":
			fmt.Fprint(w, `{"Answer":[{"data":"198.18.5.193"}]}`)
		default:
			w.WriteHeader(204)
		}
	}))
	defer server.Close()
	stubSystemDNS(t, func(string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.20.30.40")}, nil
	})
	path := filepath.Join(t.TempDir(), "applied.json")
	err := applyFlClashRuntimeWithStateDNSMode(server.Client(), flClashController{baseURL: server.URL}, raw, path, "split", true, true)
	if !errors.Is(err, errFlClashDNSVerification) {
		t.Fatalf("deferred fake answer must be fatal, got %v", err)
	}
	if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
		t.Fatal("failed deferred verification persisted a hash")
	}
}

func TestCompleteDeferredGateMergesSettingsAndConfigFakeRanges(t *testing.T) {
	answer := "100.64.1.2"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dns/query":
			fmt.Fprintf(w, `{"Answer":[{"data":%q}]}`, answer)
		default:
			w.WriteHeader(204)
		}
	}))
	defer server.Close()
	root := t.TempDir()
	store := AppSettingsStore{Root: root}
	settings, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	settings.ControllerURL = server.URL
	if err = store.Save(settings); err != nil {
		t.Fatal(err)
	}
	raw := []byte("rules: ['MATCH,DIRECT']\ndns:\n  enhanced-mode: fake-ip\n  fake-ip-range: 198.18.0.0/16\n")
	if err = os.WriteFile(filepath.Join(root, "split"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	stubSystemDNS(t, func(string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.20.30.40")}, nil
	})
	rules := []RouteRule{{Enabled: true, Kind: "domain", Match: "db.example.com"}}
	if _, err = completeDeferredFlClashDNS(root, "split", rules, []string{"100.64.0.0/10"}); err == nil || !strings.Contains(err.Error(), "未生效") {
		t.Fatalf("settings fake range was not enforced on the controller path: %v", err)
	}
	answer = "198.18.5.5"
	if _, err = completeDeferredFlClashDNS(root, "split", rules, nil); err == nil || !strings.Contains(err.Error(), "未生效") {
		t.Fatalf("generated config fake range was not enforced on the controller path: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, flClashAppliedRuntimeFileName)); !os.IsNotExist(err) {
		t.Fatal("failed deferred gate persisted a success hash")
	}
}

func TestDeferredGateUsesGeneratedFakeRangeOnSystemPath(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dns/query":
			fmt.Fprint(w, `{"Answer":[{"data":"10.20.30.40"}]}`)
		default:
			w.WriteHeader(204)
		}
	}))
	defer server.Close()
	root := t.TempDir()
	store := AppSettingsStore{Root: root}
	settings, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	settings.ControllerURL = server.URL
	if err = store.Save(settings); err != nil {
		t.Fatal(err)
	}
	// The generated runtime carries a range outside the builtin 198.18.0.0/15 and
	// the operator settings leave FakeIPRanges empty.
	raw := []byte("rules: ['MATCH,DIRECT']\ndns:\n  enhanced-mode: fake-ip\n  fake-ip-range: 100.64.0.0/10\n")
	if err = os.WriteFile(filepath.Join(root, "split"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	stubSystemDNS(t, func(string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("100.64.1.2")}, nil
	})
	rules := []RouteRule{{Enabled: true, Kind: "domain", Match: "db.example.com"}}
	if _, err = completeDeferredFlClashDNS(root, "split", rules, nil); err == nil || !strings.Contains(err.Error(), "系统 DNS 仍返回 fake-IP") {
		t.Fatalf("generated fake range was not enforced on the OS path: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(root, flClashAppliedRuntimeFileName)); !os.IsNotExist(statErr) {
		t.Fatal("failed deferred gate persisted a success hash")
	}
}

func TestDNSWatchdogUsesGeneratedFakeRange(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dns/query":
			fmt.Fprint(w, `{"Answer":[{"data":"10.20.30.40"}]}`)
		default:
			w.WriteHeader(204)
		}
	}))
	defer server.Close()
	root := t.TempDir()
	store := AppSettingsStore{Root: root}
	settings, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	settings.ControllerURL = server.URL
	if err = store.Save(settings); err != nil {
		t.Fatal(err)
	}
	raw := []byte("rules: ['MATCH,DIRECT']\ndns:\n  enhanced-mode: fake-ip\n  fake-ip-range: 100.64.0.0/10\n")
	if err = os.WriteFile(filepath.Join(root, "split"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	stubSystemDNS(t, func(string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("100.64.1.2")}, nil
	})
	if !flClashDomainDNSStale(root, "split", []RouteRule{{Enabled: true, Kind: "domain", Match: "db.example.com"}}) {
		t.Fatal("watchdog missed a fake answer covered only by the generated fake-ip-range")
	}
}

func TestDeferredGateWarnsOnSingleControllerServerError(t *testing.T) {
	var badCalls, goodCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/dns/query" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.URL.Query().Get("name") == "bad.example.com" {
			badCalls.Add(1)
			http.Error(w, "resolver timeout", http.StatusInternalServerError)
			return
		}
		goodCalls.Add(1)
		fmt.Fprint(w, `{"Answer":[{"data":"10.20.30.40"}]}`)
	}))
	defer server.Close()
	root := t.TempDir()
	store := AppSettingsStore{Root: root}
	settings, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	settings.ControllerURL = server.URL
	if err = store.Save(settings); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(root, "split"), []byte("rules: ['MATCH,DIRECT']\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stubSystemDNS(t, func(string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.20.30.40")}, nil
	})
	rules := []RouteRule{
		{Enabled: true, Kind: "domain", Match: "bad.example.com"},
		{Enabled: true, Kind: "domain", Match: "good.example.com"},
	}
	warnings, err := completeDeferredFlClashDNS(root, "split", rules, nil)
	if err != nil {
		t.Fatalf("one failing domain blocked the apply: %v", err)
	}
	if badCalls.Load() != 2 {
		t.Fatalf("failing domain was not retried exactly once: %d", badCalls.Load())
	}
	if goodCalls.Load() == 0 {
		t.Fatal("healthy domain was not probed")
	}
	if !strings.Contains(strings.Join(warnings, "\n"), "域名 bad.example.com 暂时无法解析") {
		t.Fatalf("missing single-domain warning: %v", warnings)
	}
	if _, err = os.Stat(filepath.Join(root, flClashAppliedRuntimeFileName)); err != nil {
		t.Fatalf("successful apply did not persist its hash: %v", err)
	}
}

func TestDeferredGateFailsWhenAllControllerProbesFail(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/dns/query" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		calls.Add(1)
		http.Error(w, "dns server down", http.StatusInternalServerError)
	}))
	defer server.Close()
	root := t.TempDir()
	store := AppSettingsStore{Root: root}
	settings, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	settings.ControllerURL = server.URL
	if err = store.Save(settings); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(root, "split"), []byte("rules: ['MATCH,DIRECT']\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stubSystemDNS(t, func(string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.20.30.40")}, nil
	})
	rules := []RouteRule{
		{Enabled: true, Kind: "domain", Match: "one.example.com"},
		{Enabled: true, Kind: "domain", Match: "two.example.com"},
	}
	_, err = completeDeferredFlClashDNS(root, "split", rules, nil)
	if !errors.Is(err, errFlClashDNSVerification) {
		t.Fatalf("a core with a broken DNS server must fail verification, got %v", err)
	}
	if calls.Load() != 4 {
		t.Fatalf("each failing domain must be retried once: %d", calls.Load())
	}
	if _, statErr := os.Stat(filepath.Join(root, flClashAppliedRuntimeFileName)); !os.IsNotExist(statErr) {
		t.Fatal("failed deferred gate persisted a success hash")
	}
}

func TestDeferredGateRejectsPersistentInvalidSystemAnswer(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/dns/query" {
			fmt.Fprint(w, `{"Answer":[{"data":"10.20.30.40"}]}`)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	root := t.TempDir()
	store := AppSettingsStore{Root: root}
	settings, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	settings.ControllerURL = server.URL
	if err = store.Save(settings); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(root, "split"), []byte("rules: ['MATCH,DIRECT']\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lookups := 0
	stubSystemDNS(t, func(string) ([]netip.Addr, error) {
		lookups++
		if lookups == 1 {
			return []netip.Addr{netip.MustParseAddr("0.0.0.0")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	})
	rules := []RouteRule{{Enabled: true, Kind: "domain", Match: "db.example.com"}}
	warnings, err := completeDeferredFlClashDNS(root, "split", rules, nil)
	if err == nil || !strings.Contains(err.Error(), "系统 DNS 返回无效地址") {
		t.Fatalf("invalid-only system answer must fail the deferred gate: %v", err)
	}
	if lookups != 2 {
		t.Fatalf("invalid-only answer was not requeried exactly once: %d", lookups)
	}
	if !strings.Contains(strings.Join(warnings, "\n"), "域名 db.example.com 暂时无法解析") {
		t.Fatalf("missing invalid-answer warning: %v", warnings)
	}
	if _, statErr := os.Stat(filepath.Join(root, flClashAppliedRuntimeFileName)); !os.IsNotExist(statErr) {
		t.Fatal("invalid-only system answer persisted a success hash")
	}
}

func TestDNSWatchdogTreatsPersistentInvalidAnswerAsStale(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/dns/query" {
			fmt.Fprint(w, `{"Answer":[{"data":"10.20.30.40"}]}`)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	root := t.TempDir()
	store := AppSettingsStore{Root: root}
	settings, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	settings.ControllerURL = server.URL
	if err = store.Save(settings); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(root, "split"), []byte("rules: ['MATCH,DIRECT']\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stubSystemDNS(t, func(string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("0.0.0.0")}, nil
	})
	if !flClashDomainDNSStale(root, "split", []RouteRule{{Enabled: true, Kind: "domain", Match: "db.example.com"}}) {
		t.Fatal("watchdog did not treat a persistent invalid-only answer as stale")
	}
}

func TestDNSGateAllowsTemporarilyUnavailableDomain(t *testing.T) {
	raw := []byte("rules: ['MATCH,DIRECT']\nx-net-router-domain-rules: [db.example.com]\n")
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
				return
			}
			fmt.Fprint(w, `{"tun":{"enable":true}}`)
		case "/dns/query":
			fmt.Fprint(w, `{"Answer":[]}`)
		default:
			w.WriteHeader(204)
		}
	}))
	defer server.Close()
	stubSystemDNS(t, unavailableDNS)
	path := filepath.Join(t.TempDir(), "applied.json")
	if err := applyFlClashRuntimeWithState(server.Client(), flClashController{baseURL: server.URL}, raw, path, "split", true); err != nil {
		t.Fatalf("unavailable domain blocked the apply: %v", err)
	}
	if puts != 1 {
		t.Fatalf("PUT count=%d", puts)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("healthy apply did not persist its hash: %v", err)
	}
	// A second apply with an unchanged profile must not reload again just
	// because the domain is still unavailable.
	if err := applyFlClashRuntimeWithState(server.Client(), flClashController{baseURL: server.URL}, raw, path, "split", false); err != nil {
		t.Fatal(err)
	}
	if puts != 1 {
		t.Fatalf("unavailable domain forced a reload: puts=%d", puts)
	}
}
