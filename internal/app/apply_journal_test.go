package app

import (
	"errors"
	"net-router/internal/network"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestApplyTransactionCommitsAndWritesJournal(t *testing.T) {
	root := t.TempDir()
	stateFile := filepath.Join(root, proxyRoutesFileName)
	if err := os.WriteFile(stateFile, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	tx, err := beginApplyTransaction(root, []string{proxyRoutesFileName})
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.Step("write", func() error { return os.WriteFile(stateFile, []byte("new"), 0o600) }); err != nil {
		t.Fatal(err)
	}
	if err = tx.Complete(); err != nil {
		t.Fatal(err)
	}
	journal, err := loadApplyJournal(root)
	if err != nil || journal.Result != "success" || len(journal.Steps) != 1 || journal.Steps[0].Status != "ok" {
		t.Fatalf("journal = %+v err=%v", journal, err)
	}
	raw, _ := os.ReadFile(stateFile)
	if string(raw) != "new" {
		t.Fatal("committed step was rolled back")
	}
}

func TestApplyTransactionRollsBackFilesAndUndo(t *testing.T) {
	root := t.TempDir()
	stateFile := filepath.Join(root, proxyRoutesFileName)
	if err := os.WriteFile(stateFile, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	tx, err := beginApplyTransaction(root, []string{proxyRoutesFileName})
	if err != nil {
		t.Fatal(err)
	}
	order := []string{}
	tx.OnRollback(func() error { order = append(order, "first"); return nil })
	tx.OnRollback(func() error { order = append(order, "second"); return nil })
	if err = tx.Step("fail", func() error {
		_ = os.WriteFile(stateFile, []byte("new"), 0o600)
		return errors.New("boom")
	}); err == nil {
		t.Fatal("failing step reported success")
	}
	if rollbackErr := tx.Rollback(errors.New("boom")); rollbackErr == nil {
		t.Fatal("rollback reported success")
	}
	raw, _ := os.ReadFile(stateFile)
	if string(raw) != "old" {
		t.Fatalf("state file was not restored: %q", raw)
	}
	if len(order) != 2 || order[0] != "second" || order[1] != "first" {
		t.Fatalf("rollback order = %v", order)
	}
	journal, _ := loadApplyJournal(root)
	if journal.Result != "rolled-back" {
		t.Fatalf("journal result = %q", journal.Result)
	}
}

func TestApplyTransactionRestoresMissingFileByRemoving(t *testing.T) {
	root := t.TempDir()
	tx, err := beginApplyTransaction(root, []string{ipv6EgressGuardFileName})
	if err != nil {
		t.Fatal(err)
	}
	stateFile := filepath.Join(root, ipv6EgressGuardFileName)
	if err = tx.Step("create", func() error { return os.WriteFile(stateFile, []byte("{}"), 0o600) }); err != nil {
		t.Fatal(err)
	}
	if err = tx.Rollback(errors.New("boom")); err == nil {
		t.Fatal("rollback reported success")
	}
	if _, statErr := os.Stat(stateFile); !os.IsNotExist(statErr) {
		t.Fatal("newly created state file survived rollback")
	}
}

func TestInstanceGuardExcludesOtherInstancesUntilReleased(t *testing.T) {
	root := t.TempDir()
	first, acquired, err := acquireInstanceGuard(root)
	if err != nil || !acquired {
		t.Fatalf("first guard acquired=%t err=%v", acquired, err)
	}
	second, acquired, err := acquireInstanceGuard(root)
	if second != nil || acquired || err != nil {
		t.Fatalf("second guard=%v acquired=%t err=%v", second, acquired, err)
	}
	first.Close()
	third, acquired, err := acquireInstanceGuard(root)
	if err != nil || !acquired {
		t.Fatalf("third guard acquired=%t err=%v", acquired, err)
	}
	third.Close()
}

func TestRollbackRestoresOriginalAndNewForwardingAdapters(t *testing.T) {
	ctx := applyRollbackContext{
		scheme: DesktopScheme{WiredID: "new"}, forwardingValue: true, forwardingKnown: true,
		previousForward: forwardingGuardState{AdapterID: "old", Original: true}, forwardingExisted: true,
		appliedForward: forwardingGuardState{AdapterID: "new", Original: true}, appliedForwardExists: true,
	}
	values := map[string]bool{"old": true, "new": false}
	err := ctx.restoreForwardingWith(network.Snapshot{}, func(id string, set *bool) (bool, error) {
		old := values[id]
		if set != nil {
			values[id] = *set
		}
		return old, nil
	})
	if err != nil || values["old"] || !values["new"] {
		t.Fatalf("forwarding state = %v, err = %v", values, err)
	}
}

func TestRollbackRestoresNewIPv6AdapterAndReprotectsOld(t *testing.T) {
	root := t.TempDir()
	old := network.Route{InterfaceID: "old", Prefix: "::/0", NextHop: "fe80::1"}
	fresh := network.Route{InterfaceID: "new", Prefix: "::/0", NextHop: "fe80::2"}
	previous := ipv6EgressGuardState{Version: stateFileVersion, AdapterIDs: []string{"old"}, Routes: ipv6GuardRoutes([]network.Route{old})}
	if err := saveIPv6EgressGuardState(filepath.Join(root, ipv6EgressGuardFileName), previous); err != nil {
		t.Fatal(err)
	}
	ctx := applyRollbackContext{root: root, previousIPv6: previous, ipv6Existed: true,
		appliedIPv6: ipv6EgressGuardState{AdapterIDs: []string{"new"}, Routes: ipv6GuardRoutes([]network.Route{fresh})}}
	routes := []network.Route{old}
	ops := ipv6EgressGuardOps{
		ReadIgnoreDefaultRoutes: func(string) (bool, error) { return false, nil },
		SetIgnoreDefaultRoutes:  func(string, bool) error { return nil },
		List:                    func() ([]network.Route, error) { return append([]network.Route(nil), routes...), nil },
		Add:                     func(route network.Route) error { routes = append(routes, route); return nil },
		Delete: func(route network.Route) error {
			for i, current := range routes {
				if current.Key() == route.Key() {
					routes = append(routes[:i], routes[i+1:]...)
					return nil
				}
			}
			return errors.New("route missing")
		},
	}
	if err := ctx.restoreIPv6With(ops); err != nil {
		t.Fatal(err)
	}
	if len(routes) != 1 || routes[0].Key() != fresh.Key() {
		t.Fatalf("IPv6 routes = %v; want only new adapter restored", routes)
	}
}

func TestConfigurationFailureRestoresMetricAndAutomaticFlag(t *testing.T) {
	original := network.Adapter{ID: "wired", Metric: 35, Automatic: true}
	current := original
	cause := errors.New("configuration failed after metric applied")
	err := applyWithMetricRollback(original, func(adapter network.Adapter, metric uint32, automatic bool) error {
		if adapter.ID != original.ID {
			t.Fatalf("restored wrong adapter: %s", adapter.ID)
		}
		current.Metric, current.Automatic = metric, automatic
		return nil
	}, func() error {
		current.Metric, current.Automatic = 1, false
		return cause
	})
	if !errors.Is(err, cause) || current.Metric != 35 || !current.Automatic {
		t.Fatalf("metric not restored: %+v, err=%v", current, err)
	}
}

func TestMetricRecoveryReportsFailureAndDoesNotRunAfterSuccess(t *testing.T) {
	cause, restoreErr := errors.New("apply failed"), errors.New("restore failed")
	calls := 0
	setter := func(network.Adapter, uint32, bool) error { calls++; return restoreErr }
	err := applyWithMetricRollback(network.Adapter{}, setter, func() error { return cause })
	if !errors.Is(err, cause) || !errors.Is(err, restoreErr) || calls != 1 {
		t.Fatalf("err=%v calls=%d", err, calls)
	}
	if err := applyWithMetricRollback(network.Adapter{}, setter, func() error { return nil }); err != nil || calls != 1 {
		t.Fatalf("successful apply restored metric: err=%v calls=%d", err, calls)
	}
}

func TestActiveFlClashRuntimeUsesLastAppliedRecord(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, flClashAppliedRuntimeFileName)
	for _, name := range []string{"flclash-wired-runtime.yaml", "flclash-split-runtime.yaml"} {
		if err := saveFlClashAppliedRuntime(path, name, "hash"); err != nil {
			t.Fatal(err)
		}
	}
	if got := activeFlClashRuntime(root); got != "flclash-split-runtime.yaml" {
		t.Fatalf("active runtime = %q", got)
	}
}

func TestMatchingFlClashRuntimeUsesControllerRatherThanSavedScheme(t *testing.T) {
	root := t.TempDir()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/rules":
			_, _ = w.Write([]byte(`{"rules":[{"type":"Match","payload":"","proxy":"DIRECT"}]}`))
		case "/configs":
			_, _ = w.Write([]byte(`{"tun":{"enable":false,"route-exclude-address":[]}}`))
		case "/proxies":
			_, _ = w.Write([]byte(`{"proxies":{}}`))
		}
	}))
	defer server.Close()
	for name, rules := range map[string]string{
		"flclash-split-runtime.yaml": "MATCH,DIRECT", "flclash-wired-runtime.yaml": "MATCH,REJECT",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("rules: [\""+rules+"\"]\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	statePath := filepath.Join(root, flClashAppliedRuntimeFileName)
	if err := saveFlClashAppliedRuntime(statePath, "flclash-split-runtime.yaml", "split-hash"); err != nil {
		t.Fatal(err)
	}
	if err := saveFlClashAppliedRuntime(statePath, "flclash-wired-runtime.yaml", "wired-hash"); err != nil {
		t.Fatal(err)
	}
	got := matchingFlClashRuntime(root, flClashController{baseURL: server.URL}, server.Client())
	if got != "flclash-split-runtime.yaml" {
		t.Fatalf("active runtime = %q", got)
	}
}
