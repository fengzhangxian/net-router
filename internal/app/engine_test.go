package app

import (
	"errors"
	"net-router/internal/network"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeNetwork struct {
	State       network.Snapshot
	Sets        int
	Adds        int
	Deletes     int
	FailSetOnce bool
	MismatchAdd bool
}

func (f *fakeNetwork) Snapshot() (network.Snapshot, error) { return f.State, nil }
func (f *fakeNetwork) SetMetric(a network.Adapter, metric uint32, auto bool) error {
	f.Sets++
	if f.FailSetOnce {
		f.FailSetOnce = false
		return errors.New("simulated API failure")
	}
	for i := range f.State.Adapters {
		if f.State.Adapters[i].ID == a.ID {
			f.State.Adapters[i].Metric = metric
			f.State.Adapters[i].Automatic = auto
			return nil
		}
	}
	return errors.New("missing adapter")
}
func (f *fakeNetwork) AddRoute(r network.Route) error {
	f.Adds++
	if f.MismatchAdd {
		r.Protocol++
	}
	f.State.Routes = append(f.State.Routes, r)
	return nil
}
func (f *fakeNetwork) DeleteRoute(r network.Route) error {
	f.Deletes++
	for i, old := range f.State.Routes {
		if old.Key() == r.Key() {
			f.State.Routes = append(f.State.Routes[:i], f.State.Routes[i+1:]...)
			return nil
		}
	}
	return errors.New("missing route")
}

func fixture() network.Snapshot {
	return network.Snapshot{Elevated: true, Adapters: []network.Adapter{
		{ID: "wired", Name: "Ethernet", Kind: "Ethernet", Up: true, Metric: 25, Automatic: true, Addresses: []string{"192.168.30.2/24"}},
		{ID: "wifi", Name: "WLAN", Kind: "Wi-Fi", Up: true, Metric: 10, Addresses: []string{"192.168.43.2/24"}},
		{ID: "vpn", Name: "OpenVPN", Kind: "Virtual", IfType: 53, Tunnel: true, Up: true, Metric: 1, Addresses: []string{"10.7.0.5/24"}},
	}, Routes: []network.Route{
		{InterfaceID: "wired", InterfaceName: "Ethernet", Prefix: "0.0.0.0/0", NextHop: "192.168.30.1", Metric: 0},
		{InterfaceID: "wifi", InterfaceName: "WLAN", Prefix: "0.0.0.0/0", NextHop: "192.168.43.1", Metric: 0},
		{InterfaceID: "wired", InterfaceName: "Ethernet", Prefix: "192.168.30.0/24", NextHop: "0.0.0.0", Metric: 256},
		{InterfaceID: "vpn", InterfaceName: "OpenVPN", Prefix: "10.31.0.0/16", NextHop: "10.7.0.1", Metric: 1},
	}}
}

func TestPriorityApplyAndRestore(t *testing.T) {
	f := &fakeNetwork{State: fixture()}
	e := Engine{Net: f, Store: Store{Root: t.TempDir()}}
	p, err := network.MakePriorityPlan(f.State, "wired", "wifi")
	if err != nil {
		t.Fatal(err)
	}
	if p.Desired != 5 {
		t.Fatalf("desired=%d", p.Desired)
	}
	if err = e.ApplyPriority(p); err != nil {
		t.Fatal(err)
	}
	if f.State.Adapters[0].Automatic || f.State.Adapters[0].Metric != 5 {
		t.Fatal("not applied")
	}
	if f.State.Adapters[1].Metric != 10 || len(f.State.Routes) != 4 {
		t.Fatal("unrelated network modified")
	}
	backups, err := e.Store.List()
	if err != nil || len(backups) != 1 {
		t.Fatalf("backup: %v", err)
	}
	if err = e.Restore(backups[0].ID); err != nil {
		t.Fatal(err)
	}
	if !f.State.Adapters[0].Automatic || f.State.Adapters[0].Metric != 25 {
		t.Fatal("original automatic state lost")
	}
}

func TestApplyAdapterMetricForWiredFailover(t *testing.T) {
	f := &fakeNetwork{State: fixture()}
	engine := Engine{Net: f, Store: Store{Root: t.TempDir()}}
	if err := engine.ApplyAdapterMetric("wired", 1); err != nil {
		t.Fatal(err)
	}
	if f.State.Adapters[0].Automatic || f.State.Adapters[0].Metric != 1 {
		t.Fatalf("wired metric not applied: %+v", f.State.Adapters[0])
	}
	if err := engine.ApplyAdapterMetric("wired", 1); err != nil {
		t.Fatal(err)
	}
	if f.Sets != 1 {
		t.Fatalf("idempotent wired apply changed metric %d times", f.Sets)
	}
}

func TestAddRouteRollsBackVerificationMismatch(t *testing.T) {
	f := &fakeNetwork{State: fixture(), MismatchAdd: true}
	engine := Engine{Net: f, Store: Store{Root: t.TempDir()}}
	route := network.Route{
		InterfaceID: "wired", Prefix: "198.51.100.0/24",
		NextHop: "192.168.30.1", Metric: 2, Protocol: 3,
	}
	if err := engine.AddRoute(route); err == nil {
		t.Fatal("mismatched route verification was accepted")
	}
	if f.Deletes != 1 {
		t.Fatalf("rollback deletes=%d", f.Deletes)
	}
	for _, current := range f.State.Routes {
		if current.Key() == route.Key() {
			t.Fatal("failed route remained installed")
		}
	}
}

func TestPriorityRejectsStaleDisconnectedAndOverlap(t *testing.T) {
	t.Run("stale", func(t *testing.T) {
		f := &fakeNetwork{State: fixture()}
		e := Engine{Net: f, Store: Store{Root: t.TempDir()}}
		p, _ := network.MakePriorityPlan(f.State, "wired", "wifi")
		f.State.Adapters[1].Metric = 20
		if e.ApplyPriority(p) == nil || f.Sets != 0 {
			t.Fatal("stale plan applied")
		}
	})
	t.Run("disconnected", func(t *testing.T) {
		s := fixture()
		s.Adapters[1].Up = false
		if _, err := network.MakePriorityPlan(s, "wired", "wifi"); err == nil {
			t.Fatal("offline wifi accepted")
		}
	})
	t.Run("overlapping VPN", func(t *testing.T) {
		s := fixture()
		s.Adapters[1].Addresses = []string{"10.31.1.2/24"}
		s.Routes = append(s.Routes, network.Route{InterfaceID: "vpn", InterfaceName: "VPN", Prefix: "10.31.1.0/25", NextHop: "10.31.0.1"})
		if _, err := network.MakePriorityPlan(s, "wired", "wifi"); err == nil {
			t.Fatal("VPN collision accepted")
		}
	})
	t.Run("broader VPN route", func(t *testing.T) {
		s := fixture()
		s.Adapters[1].Addresses = []string{"10.31.1.2/24"}
		s.Routes = append(s.Routes, network.Route{InterfaceID: "vpn", InterfaceName: "VPN", Prefix: "10.31.0.0/16", NextHop: "10.31.0.1"})
		if _, err := network.MakePriorityPlan(s, "wired", "wifi"); err != nil {
			t.Fatalf("broader VPN route rejected: %v", err)
		}
	})
	t.Run("effective cost", func(t *testing.T) {
		s := fixture()
		s.Routes[0].Metric = 20
		if _, err := network.MakePriorityPlan(s, "wired", "wifi"); err == nil {
			t.Fatal("impossible priority accepted")
		}
	})
	t.Run("not elevated", func(t *testing.T) {
		s := fixture()
		s.Elevated = false
		f := &fakeNetwork{State: s}
		e := Engine{Net: f, Store: Store{Root: t.TempDir()}}
		p, _ := network.MakePriorityPlan(s, "wired", "wifi")
		if e.ApplyPriority(p) == nil || f.Sets != 0 {
			t.Fatal("nonadmin mutation")
		}
	})
}

func TestPriorityRollsBackAndRefusesLaterChanges(t *testing.T) {
	f := &fakeNetwork{State: fixture(), FailSetOnce: true}
	e := Engine{Net: f, Store: Store{Root: t.TempDir()}}
	p, _ := network.MakePriorityPlan(f.State, "wired", "wifi")
	if e.ApplyPriority(p) == nil {
		t.Fatal("API failure ignored")
	}
	if f.Sets != 2 || f.State.Adapters[0].Metric != 25 {
		t.Fatal("rollback did not run")
	}
	p, _ = network.MakePriorityPlan(f.State, "wired", "wifi")
	if err := e.ApplyPriority(p); err != nil {
		t.Fatal(err)
	}
	backups, _ := e.Store.List()
	f.State.Adapters[0].Metric = 99
	if e.Restore(backups[0].ID) == nil || f.State.Adapters[0].Metric != 99 {
		t.Fatal("overwrote later changes")
	}
}

func TestBackupFailurePreventsNetworkMutation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, []byte("blocked"), 0600); err != nil {
		t.Fatal(err)
	}
	f := &fakeNetwork{State: fixture()}
	e := Engine{Net: f, Store: Store{Root: path}}
	p, _ := network.MakePriorityPlan(f.State, "wired", "wifi")
	if e.ApplyPriority(p) == nil || f.Sets != 0 {
		t.Fatal("network changed without backup")
	}
}

func TestRouteOwnershipAndValidation(t *testing.T) {
	f := &fakeNetwork{State: fixture()}
	e := Engine{Net: f, Store: Store{Root: t.TempDir()}}
	r := network.Route{InterfaceID: "wired", Prefix: "10.50.0.0/16", NextHop: "192.168.30.1", Metric: 10}
	if err := e.AddRoute(r); err != nil {
		t.Fatal(err)
	}
	if e.AddRoute(r) == nil || f.Adds != 1 {
		t.Fatal("overwrote existing route")
	}
	backups, _ := e.Store.List()
	if err := e.Restore(backups[0].ID); err != nil {
		t.Fatal(err)
	}
	if f.Deletes != 1 || len(f.State.Routes) != 4 {
		t.Fatal("deleted unrelated routes")
	}
	for _, prefix := range []string{"0.0.0.0/0", "10.50.1.1/16", "not-a-prefix"} {
		bad := r
		bad.Prefix = prefix
		if network.ValidateRoute(f.State, bad) == nil {
			t.Fatalf("accepted %s", prefix)
		}
	}
	r.NextHop = "192.168.99.1"
	if network.ValidateRoute(f.State, r) == nil {
		t.Fatal("offlink gateway accepted")
	}
	r.InterfaceID = "vpn"
	r.NextHop = "10.7.0.1"
	if network.ValidateRoute(f.State, r) == nil {
		t.Fatal("VPN modification accepted")
	}
}

func TestPreparedBackupAlsoProtectsLaterChanges(t *testing.T) {
	f := &fakeNetwork{State: fixture()}
	e := Engine{Net: f, Store: Store{Root: t.TempDir()}}
	b := newBackup("metric")
	b.Adapter = f.State.Adapters[0]
	b.AppliedMetric = 5
	if err := e.Store.Save(b); err != nil {
		t.Fatal(err)
	}
	f.State.Adapters[0].Automatic = false
	f.State.Adapters[0].Metric = 70
	if err := e.Restore(b.ID); err == nil || !strings.Contains(err.Error(), "其他程序") {
		t.Fatal("prepared backup overwrote unrelated state")
	}
}
