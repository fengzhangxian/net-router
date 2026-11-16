package app

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"testing"
)

func TestTargetGuardDisableFailureFailsApply(t *testing.T) {
	tx, err := beginApplyTransaction(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	cause := errors.New("delete denied")
	old := targetGuardFilter{"target", netip.MustParsePrefix("192.0.2.0/24"), 11}
	op := &fakeTargetGuardOperator{filters: []targetGuardFilter{old}, replaceErr: cause}
	applied := false
	err = applyConfigurationWithTargetGuard(tx, false, targetGuardActions{
		Cleanup: func() error { return cleanupTargetGuards(op) },
	}, func() error { applied = true; return nil })
	if !errors.Is(err, cause) || applied {
		t.Fatalf("disable reported success or continued: %v applied=%t", err, applied)
	}
	if !reflect.DeepEqual(op.filters, []targetGuardFilter{old}) {
		t.Fatalf("failed deletion changed filters: %+v", op.filters)
	}
	_ = tx.Rollback(err)
	journal, err := loadApplyJournal(tx.root)
	if err != nil || journal.Result == "success" || journal.Steps[0].Status != "failed" {
		t.Fatalf("journal=%+v err=%v", journal, err)
	}
}

func TestTargetGuardPrecedesRuntimeRoutesAndResolvedAddresses(t *testing.T) {
	for _, failGuard := range []bool{false, true} {
		tx, err := beginApplyTransaction(t.TempDir(), nil)
		if err != nil {
			t.Fatal(err)
		}
		var order []string
		cause := errors.New("install failed")
		err = applyConfigurationWithTargetGuard(tx, true, targetGuardActions{Reconcile: func() (func() error, error) {
			order = append(order, "guard")
			if failGuard {
				return nil, cause
			}
			return func() error { return nil }, nil
		}}, func() error {
			for _, step := range []string{"runtime", "routes", "resolved-addresses"} {
				if err := tx.Step(step, func() error { order = append(order, step); return nil }); err != nil {
					return err
				}
			}
			return nil
		})
		want := []string{"guard", "runtime", "routes", "resolved-addresses"}
		if failGuard {
			want = []string{"guard"}
			if !errors.Is(err, cause) {
				t.Fatalf("error=%v", err)
			}
		} else if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(order, want) {
			t.Fatalf("order=%v want=%v", order, want)
		}
	}
}

func TestPublishConfigurationStateFlushesAfterRoutesAndVerifiesLast(t *testing.T) {
	for _, failVerify := range []bool{false, true} {
		tx, err := beginApplyTransaction(t.TempDir(), nil)
		if err != nil {
			t.Fatal(err)
		}
		var order []string
		verifyErr := errors.New("system still fake")
		steps := configurationPublishSteps{
			RefreshGuard:  func() error { order = append(order, "guard"); return nil },
			RebuildRoutes: func() error { order = append(order, "routes"); return nil },
			FlushDNS:      func() error { order = append(order, "flush"); return nil },
			VerifySystemDNS: func() error {
				order = append(order, "verify-system")
				if failVerify {
					return verifyErr
				}
				return nil
			},
		}
		err = publishConfigurationState(tx, steps)
		want := []string{"guard", "routes", "flush", "verify-system"}
		if failVerify {
			if !errors.Is(err, verifyErr) {
				t.Fatalf("error=%v", err)
			}
		} else if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(order, want) {
			t.Fatalf("order=%v want=%v", order, want)
		}
	}
}

func TestTargetGuardRollbackRestoresRoutesBeforeFilters(t *testing.T) {
	for _, failRestore := range []bool{false, true} {
		tx, err := beginApplyTransaction(t.TempDir(), nil)
		if err != nil {
			t.Fatal(err)
		}
		var order []string
		installed := false
		restoreErr := errors.New("route restore failed")
		tx.OnRollback(func() error { order = append(order, "capture"); return nil })
		tx.OnRestore(func() error {
			order = append(order, "routes")
			if !installed {
				t.Fatal("protection removed before route restore")
			}
			if failRestore {
				return restoreErr
			}
			return nil
		})
		cause := errors.New("apply failed")
		err = applyConfigurationWithTargetGuard(tx, true, targetGuardActions{Reconcile: func() (func() error, error) {
			installed = true
			return func() error { order = append(order, "filters"); installed = false; return nil }, nil
		}}, func() error { return cause })
		err = tx.Rollback(err)
		if !errors.Is(err, cause) {
			t.Fatalf("lost original failure: %v", err)
		}
		want := []string{"capture", "routes", "filters"}
		result := "rolled-back"
		if failRestore {
			want = []string{"capture", "routes"}
			result = "rollback-failed"
			if !errors.Is(err, restoreErr) {
				t.Fatalf("lost restore failure: %v", err)
			}
		}
		if installed != failRestore || !reflect.DeepEqual(order, want) {
			t.Fatalf("installed=%t order=%v", installed, order)
		}
		journal, err := loadApplyJournal(tx.root)
		if err != nil || journal.Result != result {
			t.Fatalf("journal=%+v err=%v", journal, err)
		}
	}
}

func TestApplyDefaultRuleDNSUsesTargetAdapter(t *testing.T) {
	snapshot := fixture()
	snapshot.Adapters[1].DNS = []string{"1.1.1.1", "2606:4700:4700::1111"}
	rules := []RouteRule{{
		Match: "example.com", Kind: "domain", TargetID: "wifi", TargetName: "WLAN", Enabled: true,
	}}
	got := applyDefaultRuleDNS(rules, "192.168.30.1", snapshot)
	if len(got) != 1 || got[0].DNS != "1.1.1.1" {
		t.Fatalf("target DNS not selected: %+v", got)
	}
}

func TestApplyDefaultRuleDNSFallsBackToCompanyDNS(t *testing.T) {
	snapshot := fixture()
	rules := []RouteRule{{
		Match: "example.com", Kind: "domain", TargetID: "wifi", TargetName: "WLAN", Enabled: true,
	}}
	got := applyDefaultRuleDNS(rules, "192.168.30.1", snapshot)
	if len(got) != 1 || got[0].DNS != "192.168.30.1" {
		t.Fatalf("fallback DNS not selected: %+v", got)
	}
}

func TestSyncRulesManagedDNSFailureKeepsCacheAndMixedFailureBlocks(t *testing.T) {
	expected, _ := managedDNSVerificationFixture(t)
	core := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/version" {
			fmt.Fprint(w, `{"version":"test"}`)
			return
		}
		w.WriteHeader(500)
		fmt.Fprint(w, "server failure: SERVFAIL")
	}))
	defer core.Close()
	rules := []RouteRule{{ID: "a", Kind: "domain", Match: "a.example.com", Enabled: true, TargetID: "vpn", LastAddress: []string{"10.80.11.73/32"}}}
	warnings, fake, err := syncRulesFromFlClash(core.Client(), flClashController{baseURL: core.URL}, fixture(), rules, nil, expected)
	if err != nil || len(warnings) == 0 || len(fake) != 0 || len(rules[0].LastAddress) != 1 || rules[0].LastAddress[0] != "10.80.11.73/32" {
		t.Fatalf("warnings=%v fake=%v err=%v rules=%+v", warnings, fake, err, rules)
	}
	rules = append(rules, RouteRule{ID: "other", Kind: "domain", Match: "other.example.com", Enabled: true, TargetID: "vpn"})
	_, _, err = syncRulesFromFlClash(core.Client(), flClashController{baseURL: core.URL}, fixture(), rules, nil, expected)
	if !errors.Is(err, errFlClashDNSVerification) {
		t.Fatalf("mixed failure=%v", err)
	}
}
