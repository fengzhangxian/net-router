package app

import (
	"errors"
	"fmt"
	"net-router/internal/network"
	"testing"
)

func TestTransientStartupErrorClassification(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"line unavailable", network.ErrPriorityLineUnavailable, true},
		{"stale preview", ErrPreviewStale, true},
		{"wrapped line unavailable", fmt.Errorf("启动应用网络方案：%w", network.ErrPriorityLineUnavailable), true},
		{"joined stale preview", errors.Join(errors.New("恢复失败"), ErrPreviewStale), true},
		{"config failure", errors.New("FlClash DNS 核验未通过"), false},
		{"nil", nil, false},
	}
	for _, tc := range cases {
		if got := transientStartupError(tc.err); got != tc.want {
			t.Fatalf("%s: transient=%t want %t", tc.name, got, tc.want)
		}
	}
}

// The startup loop classifies by sentinel, so the two producers must return
// those values rather than equally worded errors of their own.
func TestPrioritySentinelsSurfaceFromProduces(t *testing.T) {
	offline := fixture()
	offline.Adapters[1].Up = false
	if _, err := network.MakePriorityPlan(offline, "wired", "wifi"); !errors.Is(err, network.ErrPriorityLineUnavailable) {
		t.Fatalf("offline line error = %v", err)
	} else if !transientStartupError(err) {
		t.Fatal("offline line was not classified as transient")
	}

	f := &fakeNetwork{State: fixture()}
	e := Engine{Net: f, Store: Store{Root: t.TempDir()}}
	p, err := network.MakePriorityPlan(f.State, "wired", "wifi")
	if err != nil {
		t.Fatal(err)
	}
	f.State.Adapters[0].Metric = 40
	if err = e.ApplyPriority(p); !errors.Is(err, ErrPreviewStale) {
		t.Fatalf("fingerprint change error = %v", err)
	} else if !transientStartupError(err) {
		t.Fatal("stale preview was not classified as transient")
	}
	if f.Sets != 0 {
		t.Fatalf("stale plan changed metrics %d times", f.Sets)
	}
}
