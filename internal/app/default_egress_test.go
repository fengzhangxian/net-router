package app

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"net-router/internal/network"
)

func egressTestSnapshot() network.Snapshot {
	return network.Snapshot{
		Adapters: []network.Adapter{
			{ID: "wired", Name: "以太网", Kind: "Ethernet", Up: true, Metric: 25, Automatic: true},
			{ID: "wifi", Name: "WLAN", Kind: "Wi-Fi", Up: true, Metric: 35, Automatic: true},
			{ID: "vpn", Name: "Secure Link", IfType: 53, Tunnel: true, Kind: "Virtual", Up: true, Metric: 5, Automatic: true},
			{ID: "vpn-noroute", Name: "Remote Link", IfType: 53, Tunnel: true, Kind: "Virtual", Up: true, Metric: 5, Automatic: true},
			{ID: "hyperv", Name: "vEthernet (Default Switch)", Kind: "Virtual", Up: true, Metric: 5, Automatic: true},
		},
		Routes: []network.Route{
			{InterfaceID: "wired", Prefix: "0.0.0.0/0", NextHop: "192.168.1.1", Metric: 25},
			{InterfaceID: "wifi", Prefix: "0.0.0.0/0", NextHop: "192.168.1.2", Metric: 35},
			{InterfaceID: "vpn", Prefix: "0.0.0.0/0", NextHop: "10.7.0.1", Metric: 5},
		},
	}
}

type egressMetricCall struct {
	ID        string
	Metric    uint32
	Automatic bool
}

type egressMetricLog struct {
	Calls  []egressMetricCall
	FailAt int
}

func (l *egressMetricLog) set(a network.Adapter, metric uint32, automatic bool) error {
	l.Calls = append(l.Calls, egressMetricCall{ID: a.ID, Metric: metric, Automatic: automatic})
	if l.FailAt > 0 && len(l.Calls) == l.FailAt {
		return errors.New("boom")
	}
	return nil
}

func TestEffectiveEgressOrderKeepsPhysicalAheadOfVPN(t *testing.T) {
	snapshot := egressTestSnapshot()
	snapshot.Adapters = append(snapshot.Adapters,
		network.Adapter{ID: "usb", Name: "USB Ethernet", Kind: "Ethernet", Up: true},
	)
	order := EffectiveEgressOrder(snapshot, []EgressPreference{{ID: "wired", Name: "以太网"}})
	ids := make([]string, len(order))
	for i, pref := range order {
		ids[i] = pref.ID
	}
	if strings.Join(ids, ",") != "wired,usb,wifi" {
		t.Fatalf("new physical adapters must append before VPNs: %v", ids)
	}
	order = EffectiveEgressOrder(snapshot, []EgressPreference{
		{ID: "wired", Name: "以太网"},
		{ID: "vpn", Name: "WireGuard Tunnel"},
	})
	ids = ids[:0]
	for _, pref := range order {
		ids = append(ids, pref.ID)
	}
	if strings.Join(ids, ",") != "wired,usb,wifi,vpn" {
		t.Fatalf("explicit VPN must stay after physical adapters: %v", ids)
	}
}

func TestDefaultEgressRowsKeepOfflineIdentityByID(t *testing.T) {
	snapshot := network.Snapshot{Adapters: []network.Adapter{
		{ID: "new-id", Name: "新隧道", IfType: 53, Tunnel: true, Kind: "Virtual", Up: true},
	}, Routes: []network.Route{{InterfaceID: "new-id", Prefix: "0.0.0.0/0", NextHop: "10.0.0.1"}}}
	rows := DefaultEgressRows(snapshot, []EgressPreference{{ID: "old-id", Name: "WireGuard 旧隧道"}})
	if len(rows) != 2 {
		t.Fatalf("expected retained slot plus new adapter: %+v", rows)
	}
	if rows[0].Found || rows[0].Preference.ID != "old-id" || !rows[0].Selected {
		t.Fatalf("offline slot lost: %+v", rows[0])
	}
	if !strings.Contains(rows[0].Note, "已移除") {
		t.Fatalf("missing offline note: %q", rows[0].Note)
	}
	if rows[1].Preference.ID != "new-id" || rows[1].Selected {
		t.Fatalf("same name must not inherit the slot: %+v", rows[1])
	}
}

func TestCheckDefaultEgressAddRequiresVPNDefaultRoute(t *testing.T) {
	snapshot := egressTestSnapshot()
	if err := CheckDefaultEgressAdd(snapshot, "vpn"); err != nil {
		t.Fatalf("eligible VPN rejected: %v", err)
	}
	if err := CheckDefaultEgressAdd(snapshot, "vpn-noroute"); err == nil {
		t.Fatal("VPN without a default route was accepted")
	}
	if err := CheckDefaultEgressAdd(snapshot, "hyperv"); err == nil {
		t.Fatal("non-VPN virtual adapter was accepted")
	}
	snapshot.Adapters[2].Up = false
	if err := CheckDefaultEgressAdd(snapshot, "vpn"); err == nil {
		t.Fatal("offline VPN was accepted")
	}
}

func TestApplyDefaultEgressAssignsOrderedMetrics(t *testing.T) {
	snapshot := egressTestSnapshot()
	log := &egressMetricLog{}
	order := []EgressPreference{
		{ID: "vpn", Name: "WireGuard Tunnel"},
		{ID: "wired", Name: "以太网"},
		{ID: "wifi", Name: "WLAN"},
	}
	result, err := ApplyDefaultEgress(snapshot, order, log.set)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Changes) != 3 || len(result.Skipped) != 0 {
		t.Fatalf("unexpected result: %+v", result)
	}
	want := []egressMetricCall{
		{ID: "vpn", Metric: 1, Automatic: false},
		{ID: "wired", Metric: 2, Automatic: false},
		{ID: "wifi", Metric: 3, Automatic: false},
	}
	for i := range want {
		if log.Calls[i] != want[i] {
			t.Fatalf("call %d = %+v, want %+v", i, log.Calls[i], want[i])
		}
	}
}

func TestApplyDefaultEgressSkipsOfflineAndKeepsSlots(t *testing.T) {
	snapshot := egressTestSnapshot()
	snapshot.Adapters[0].Up = false // wired cable down; Wi-Fi temporary fallback
	log := &egressMetricLog{}
	result, err := ApplyDefaultEgress(snapshot, []EgressPreference{
		{ID: "wired"}, {ID: "wifi"},
	}, log.set)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Skipped) != 1 || result.Skipped[0].Preference.ID != "wired" {
		t.Fatalf("offline adapter was not skipped: %+v", result.Skipped)
	}
	if len(log.Calls) != 1 || log.Calls[0].ID != "wifi" || log.Calls[0].Metric != 2 {
		t.Fatalf("fallback metric must keep the slot gap: %+v", log.Calls)
	}
}

func TestApplyDefaultEgressRollsBackOnWriteFailure(t *testing.T) {
	snapshot := egressTestSnapshot()
	log := &egressMetricLog{FailAt: 3}
	_, err := ApplyDefaultEgress(snapshot, []EgressPreference{
		{ID: "wired"}, {ID: "wifi"}, {ID: "vpn"},
	}, log.set)
	if err == nil {
		t.Fatal("expected failure")
	}
	want := []egressMetricCall{
		{ID: "wired", Metric: 1, Automatic: false},
		{ID: "wifi", Metric: 2, Automatic: false},
		{ID: "vpn", Metric: 33, Automatic: false},
		{ID: "wifi", Metric: 35, Automatic: true},
		{ID: "wired", Metric: 25, Automatic: true},
	}
	if len(log.Calls) != len(want) {
		t.Fatalf("calls = %+v, want %+v", log.Calls, want)
	}
	for i := range want {
		if log.Calls[i] != want[i] {
			t.Fatalf("call %d = %+v, want %+v", i, log.Calls[i], want[i])
		}
	}
}

func TestApplyDefaultEgressEmptyOrderIsInert(t *testing.T) {
	log := &egressMetricLog{}
	result, err := ApplyDefaultEgress(egressTestSnapshot(), nil, log.set)
	if err != nil {
		t.Fatal(err)
	}
	if len(log.Calls) != 0 || len(result.Changes) != 0 || len(result.Order) != 0 {
		t.Fatalf("empty order must leave legacy metrics alone: %+v %+v", result, log.Calls)
	}
}

func TestApplyDefaultEgressWithSyncRollsBackAllMetrics(t *testing.T) {
	snapshot := egressTestSnapshot()
	log := &egressMetricLog{}
	result, err := ApplyDefaultEgressWithSync(snapshot, []EgressPreference{
		{ID: "wired"}, {ID: "wifi"}, {ID: "vpn"},
	}, log.set, func() error { return errors.New("配置同步失败") })
	if err == nil || !strings.Contains(err.Error(), "配置同步失败") {
		t.Fatalf("sync failure not returned: %v", err)
	}
	if !result.RolledBack {
		t.Fatal("result must report rollback")
	}
	tail := log.Calls[len(log.Calls)-3:]
	want := []egressMetricCall{
		{ID: "vpn", Metric: 5, Automatic: true},
		{ID: "wifi", Metric: 35, Automatic: true},
		{ID: "wired", Metric: 25, Automatic: true},
	}
	for i := range want {
		if tail[i] != want[i] {
			t.Fatalf("rollback %d = %+v, want %+v", i, tail[i], want[i])
		}
	}
}

func TestDefaultEgressEditorDraftLifecycle(t *testing.T) {
	root := t.TempDir()
	applied := []EgressPreference{{ID: "wired", Name: "以太网"}, {ID: "wifi", Name: "WLAN"}}
	editor, err := OpenDefaultEgressEditor(root, applied)
	if err != nil {
		t.Fatal(err)
	}
	if editor.Dirty {
		t.Fatal("fresh editor is dirty")
	}
	if err = editor.Move("wifi", -1); err != nil {
		t.Fatal(err)
	}
	if !editor.Dirty || !egressIDsEqual(editor.Working, []EgressPreference{{ID: "wifi"}, {ID: "wired"}}) {
		t.Fatalf("move not applied: %+v", editor.Working)
	}
	if _, statErr := os.Stat(filepath.Join(root, defaultEgressDraftName)); statErr != nil {
		t.Fatalf("draft not persisted: %v", statErr)
	}
	reopened, err := OpenDefaultEgressEditor(root, applied)
	if err != nil {
		t.Fatal(err)
	}
	if !reopened.Dirty || reopened.Working[0].ID != "wifi" {
		t.Fatalf("draft not restored: %+v", reopened)
	}
	if err = reopened.Reset(); err != nil {
		t.Fatal(err)
	}
	if reopened.Dirty || reopened.Working[0].ID != "wired" {
		t.Fatalf("reset failed: %+v", reopened)
	}
	if _, statErr := os.Stat(filepath.Join(root, defaultEgressDraftName)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("reset must remove the draft: %v", statErr)
	}
	if err = reopened.Include("vpn", "WireGuard Tunnel"); err != nil {
		t.Fatal(err)
	}
	if err = reopened.Commit(); err != nil {
		t.Fatal(err)
	}
	if reopened.Dirty || len(reopened.AppliedOrder()) != 3 || reopened.AppliedOrder()[2].ID != "vpn" {
		t.Fatalf("commit failed: %+v", reopened)
	}
	if _, statErr := os.Stat(filepath.Join(root, defaultEgressDraftName)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("commit must remove the draft: %v", statErr)
	}
}

func TestDefaultEgressEditorDiscardsStaleDraft(t *testing.T) {
	root := t.TempDir()
	applied := []EgressPreference{{ID: "wired"}, {ID: "wifi"}}
	editor, err := OpenDefaultEgressEditor(root, applied)
	if err != nil {
		t.Fatal(err)
	}
	if err = editor.Move("wifi", -1); err != nil {
		t.Fatal(err)
	}
	// The scheme was applied elsewhere with a different base; the pending
	// order must not survive into the new base.
	reopened, err := OpenDefaultEgressEditor(root, []EgressPreference{{ID: "wifi"}, {ID: "wired"}})
	if err != nil {
		t.Fatal(err)
	}
	if reopened.Dirty {
		t.Fatal("stale draft was kept")
	}
	if !egressIDsEqual(reopened.Working, []EgressPreference{{ID: "wifi"}, {ID: "wired"}}) {
		t.Fatalf("stale base adopted: %+v", reopened.Working)
	}
	if _, statErr := os.Stat(filepath.Join(root, defaultEgressDraftName)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("stale draft file must be removed: %v", statErr)
	}
}

func TestDefaultEgressEditorRejectsDuplicateInclude(t *testing.T) {
	editor, err := OpenDefaultEgressEditor(t.TempDir(), []EgressPreference{{ID: "wired"}})
	if err != nil {
		t.Fatal(err)
	}
	if err = editor.Include("wired", "以太网"); err == nil {
		t.Fatal("duplicate include accepted")
	}
	if len(editor.Working) != 1 {
		t.Fatalf("duplicate changed the draft: %+v", editor.Working)
	}
}

func TestEgressOrderWithFirstPinsManualWired(t *testing.T) {
	order := []EgressPreference{{ID: "vpn"}, {ID: "wifi"}, {ID: "wired"}}
	got := EgressOrderWithFirst(order, "wired")
	if len(got) != 3 || got[0].ID != "wired" || got[1].ID != "vpn" || got[2].ID != "wifi" {
		t.Fatalf("wired not moved to the front: %+v", got)
	}
	if len(order) != 3 || order[0].ID != "vpn" {
		t.Fatalf("input order mutated: %+v", order)
	}
	if got = EgressOrderWithFirst(order, "absent"); len(got) != 0 {
		t.Fatalf("unranked adapter must keep legacy behaviour: %+v", got)
	}
}

func TestEffectiveEgressOrderEmptyStaysEmpty(t *testing.T) {
	if got := EffectiveEgressOrder(egressTestSnapshot(), nil); len(got) != 0 {
		t.Fatalf("empty order must not activate the legacy plan implicitly: %+v", got)
	}
}

func TestAppliedOrderForSavePersistsNewPhysicalAdapters(t *testing.T) {
	editor, err := OpenDefaultEgressEditor(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := editor.AppliedOrderForSave(egressTestSnapshot()); len(got) != 0 {
		t.Fatalf("empty draft must stay empty: %+v", got)
	}
	if err = editor.Include("wifi", "WLAN"); err != nil {
		t.Fatal(err)
	}
	got := editor.AppliedOrderForSave(egressTestSnapshot())
	if len(got) != 2 || got[0].ID != "wifi" || got[1].ID != "wired" {
		t.Fatalf("new physical adapters not persisted at the tail: %+v", got)
	}
}

func TestDefaultEgressEditorAdoptAppliedClearsDraft(t *testing.T) {
	root := t.TempDir()
	editor, err := OpenDefaultEgressEditor(root, []EgressPreference{{ID: "wired"}})
	if err != nil {
		t.Fatal(err)
	}
	if err = editor.Move("wired", 0); err != nil {
		t.Fatal(err)
	}
	if err = editor.Include("wifi", "WLAN"); err != nil {
		t.Fatal(err)
	}
	if err = editor.AdoptApplied([]EgressPreference{{ID: "wifi"}, {ID: "wired"}}); err != nil {
		t.Fatal(err)
	}
	if editor.Dirty || editor.Working[0].ID != "wifi" {
		t.Fatalf("adopt failed: %+v", editor)
	}
	if _, statErr := os.Stat(filepath.Join(root, defaultEgressDraftName)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("adopt must clear the draft: %v", statErr)
	}
}

func TestSchemePersistsDefaultEgress(t *testing.T) {
	store := SchemeStore{Root: t.TempDir()}
	scheme := DesktopScheme{
		ID: "default", Name: "智能分流", Mode: "split", Enabled: true,
		WiredID: "wired-id", WiredName: "以太网", WifiID: "wifi-id", WifiName: "WLAN",
		DefaultEgress: []EgressPreference{
			{ID: "wifi-id", Name: "WLAN"},
			{ID: "vpn-id", Name: "WireGuard Tunnel"},
			{ID: "wifi-id", Name: "重复项"},
			{ID: "", Name: "空项"},
		},
	}
	if err := store.Save(scheme); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.DefaultEgress) != 2 {
		t.Fatalf("normalization failed: %+v", loaded.DefaultEgress)
	}
	if loaded.DefaultEgress[0].ID != "wifi-id" || loaded.DefaultEgress[1].ID != "vpn-id" {
		t.Fatalf("order or identity lost: %+v", loaded.DefaultEgress)
	}
}

func TestApplyEgressOrderAdoptsDraftWithoutWindow(t *testing.T) {
	root := t.TempDir()
	snapshot := egressTestSnapshot()
	snapshot.Adapters[0].Up = false
	fake := &fakeNetwork{State: snapshot}
	a := newApp(Engine{Net: fake, Store: Store{Root: root}})
	defer a.stopBackground()
	editor, err := OpenDefaultEgressEditor(root, []EgressPreference{{ID: "wired", Name: "以太网"}, {ID: "wifi", Name: "WLAN"}})
	if err != nil {
		t.Fatal(err)
	}
	if err = editor.Move("wifi", -1); err != nil {
		t.Fatal(err)
	}
	a.egressEdit = editor
	order := []EgressPreference{{ID: "wifi", Name: "WLAN"}, {ID: "wired", Name: "以太网"}}
	if err = a.applyEgressOrder(order, snapshot, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if a.egressEdit.Dirty || len(a.egressEdit.Base) != 2 || a.egressEdit.Base[0].ID != "wifi" {
		t.Fatalf("egress draft not adopted: %+v", a.egressEdit)
	}
	if !strings.Contains(a.status, "本次跳过") {
		t.Fatalf("expected skipped adapter status, got %q", a.status)
	}
}
