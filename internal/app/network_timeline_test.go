package app

import (
	"fmt"
	"net-router/internal/network"
	"testing"
	"time"
)

func TestNetworkRecoveryWaitResumeAndDeduplicate(t *testing.T) {
	var state networkRecoveryState
	now := time.Unix(1000, 0)
	if !state.needsRecovery("first") {
		t.Fatal("initial observation must verify runtime")
	}
	state.complete(now, "first", "网络已就绪")
	if state.needsRecovery("first") {
		t.Fatal("healthy poll must not reload runtime")
	}
	state.wait(now.Add(time.Second), "网络断开")
	state.wait(now.Add(2*time.Second), "网络断开")
	if got := len(state.snapshot()); got != 2 {
		t.Fatalf("duplicate wait events: %d", got)
	}
	if !state.needsRecovery("first") {
		t.Fatal("same-mode reconnect must recover")
	}
	state.complete(now.Add(3*time.Second), "first", "网络恢复完成")
	if state.needsRecovery("first") {
		t.Fatal("self-generated notifications must not recover twice")
	}
	if !state.needsRecovery("changed") {
		t.Fatal("gateway change must recover")
	}
}

func TestNetworkRecoveryHeartbeatDetectsGapOnce(t *testing.T) {
	var state networkRecoveryState
	now := time.Unix(1000, 0)
	state.complete(now, "same", "就绪")
	if state.heartbeat(now, time.Minute) || state.heartbeat(now.Add(4*time.Second), time.Minute) {
		t.Fatal("ordinary heartbeat treated as wake")
	}
	if state.heartbeat(now.Add(80*time.Second), time.Minute) {
		t.Fatal("slow inspection mistaken for wake")
	}
	if !state.heartbeat(now.Add(4*time.Minute), time.Minute) {
		t.Fatal("wake gap missed")
	}
	if state.heartbeat(now.Add(4*time.Minute+4*time.Second), time.Minute) {
		t.Fatal("wake repeated")
	}
	if !state.needsRecovery("same") {
		t.Fatal("wake must verify same network")
	}
}

func TestNetworkTimelineBoundedAndSnapshotIndependent(t *testing.T) {
	var state networkRecoveryState
	for i := 0; i < networkTimelineLimit+20; i++ {
		state.wait(time.Unix(int64(i), 0), fmt.Sprint(i))
	}
	events := state.snapshot()
	if len(events) != networkTimelineLimit || events[0].Reason != "20" {
		t.Fatalf("history not bounded: %+v", events)
	}
	events[0].Reason = "changed"
	if state.snapshot()[0].Reason == "changed" {
		t.Fatal("snapshot aliases internal history")
	}
}

func TestNetworkFingerprintLUIDChangeTriggersRecovery(t *testing.T) {
	scheme := DesktopScheme{Mode: "split", WiredID: "wired"}
	snapshot := network.Snapshot{Adapters: []network.Adapter{{ID: "wired", Name: "Wired", Up: true, Index: 3, LUID: 11}}}
	first := networkFingerprint(scheme, snapshot, "split", "")
	var state networkRecoveryState
	state.complete(time.Unix(1000, 0), first, "ready")
	snapshot.Adapters[0].LUID = 22
	changed := networkFingerprint(scheme, snapshot, "split", "")
	if changed == first || !state.needsRecovery(changed) {
		t.Fatal("adapter recreation did not trigger recovery")
	}
	state.complete(time.Unix(1001, 0), changed, "ready")
	if state.needsRecovery(changed) {
		t.Fatal("unchanged LUID repeatedly triggers recovery")
	}
}

func TestNetworkFingerprintIgnoresAppliedMetricsButTracksGateway(t *testing.T) {
	scheme := DesktopScheme{Mode: "split", WiredID: "wired", WifiID: "wifi"}
	snapshot := network.Snapshot{
		Adapters: []network.Adapter{{ID: "wired", Up: true, Index: 3}, {ID: "wifi", Up: true, Index: 7}},
		Routes: []network.Route{
			{InterfaceID: "wired", Prefix: "0.0.0.0/0", NextHop: "192.168.1.1", Metric: 10, LUID: 11},
			{InterfaceID: "wifi", Prefix: "0.0.0.0/0", NextHop: "192.168.50.1", Metric: 50, LUID: 12},
		},
	}
	first := networkFingerprint(scheme, snapshot, "split", "")
	// Applying NIC priority rewrites the metric; that must not look like a
	// different network or every recovery would trigger another apply.
	snapshot.Routes[0].Metric = 1
	if again := networkFingerprint(scheme, snapshot, "split", ""); again != first {
		t.Fatalf("applied metric changed fingerprint: %s != %s", again, first)
	}
	snapshot.Routes[0].NextHop = "192.168.1.254"
	if changed := networkFingerprint(scheme, snapshot, "split", ""); changed == first {
		t.Fatal("gateway change not detected")
	}
	if changed := networkFingerprint(scheme, snapshot, "wifi", ""); changed == first {
		t.Fatal("effective mode change not detected")
	}
}

func TestNetworkTimelineSeparatesWaitingRecoveringAndDone(t *testing.T) {
	var state networkRecoveryState
	now := time.Unix(1000, 0)
	state.wait(now, "暂无可用网络，等待网络恢复")
	state.begin(now.Add(time.Second), "线路模式切换为仅无线")
	state.complete(now.Add(2*time.Second), "wifi", "网络已恢复，仅无线继续运行")
	events := state.snapshot()
	if len(events) != 3 {
		t.Fatalf("expected wait, recovering, done; got %+v", events)
	}
	for index, want := range []string{"等待", "恢复中", "完成"} {
		if events[index].Phase != want {
			t.Fatalf("event %d phase=%s want %s", index, events[index].Phase, want)
		}
	}
}

func TestNetworkApplyPauseWaitsForExplicitResume(t *testing.T) {
	var state networkRecoveryState
	now := time.Unix(1000, 0)
	state.complete(now, "same", "就绪")
	state.pauseNetworkApply(now.Add(time.Second), "历史配置已恢复，等待显式确认应用")
	if paused, reason := state.pausedNetworkApply(); !paused || reason != "历史配置已恢复，等待显式确认应用" {
		t.Fatalf("pause not visible: %t %q", paused, reason)
	}
	if !state.needsRecovery("same") {
		t.Fatal("inspection would skip the restored configuration")
	}
	state.resumeNetworkApply(now.Add(2 * time.Second))
	if paused, _ := state.pausedNetworkApply(); paused {
		t.Fatal("explicit apply did not release pause")
	}
	if !state.needsForceApply() {
		t.Fatal("explicit apply must force one full sync")
	}
	state.complete(now.Add(3*time.Second), "same", "已应用恢复的配置")
	if state.needsForceApply() {
		t.Fatal("force apply survived a successful sync")
	}
}

func TestNetworkApplyPauseCancelDoesNotForceApply(t *testing.T) {
	var state networkRecoveryState
	now := time.Unix(1000, 0)
	state.pauseNetworkApply(now, "历史配置已恢复，等待显式确认应用")
	state.cancelNetworkApplyPause(now.Add(time.Second))
	if paused, _ := state.pausedNetworkApply(); paused {
		t.Fatal("cancel kept the pause")
	}
	if state.needsForceApply() {
		t.Fatal("failed restore must not force a configuration apply")
	}
	if !state.needsRecovery("same") {
		t.Fatal("inspection must re-validate the current network after cancel")
	}
}

func TestNetworkApplyPauseAfterExplicitApplyDoesNotSyncTwice(t *testing.T) {
	var state networkRecoveryState
	now := time.Unix(1000, 0)
	state.pauseNetworkApply(now, "历史配置已恢复，等待显式确认应用")
	state.releaseNetworkApplyPause(now.Add(time.Second), "配置已显式应用，巡检将复核网络")
	if paused, _ := state.pausedNetworkApply(); paused {
		t.Fatal("explicit apply kept the pause")
	}
	if state.needsForceApply() {
		t.Fatal("explicit apply scheduled a duplicate sync")
	}
	if !state.needsRecovery("same") {
		t.Fatal("inspection must still verify runtime after an explicit apply")
	}
}

func TestNetworkRecoveryFailureRetriesWithoutFalseCompletion(t *testing.T) {
	var state networkRecoveryState
	now := time.Unix(1000, 0)
	state.complete(now, "same", "就绪")
	state.fail(now, "恢复失败")
	if !state.needsRecovery("same") {
		t.Fatal("failure discarded retry")
	}
	if state.ready(now.Add(5 * time.Second)) {
		t.Fatal("retry storm")
	}
	if !state.ready(now.Add(30 * time.Second)) {
		t.Fatal("retry never becomes ready")
	}
	events := state.snapshot()
	if events[len(events)-1].Phase != "等待" {
		t.Fatal("failure reported completion")
	}
}

func TestNetworkRecoveryReadyForUnblocksWhenFingerprintChanges(t *testing.T) {
	var state networkRecoveryState
	now := time.Unix(1000, 0)
	state.failFor(now, "fp-outage", "恢复失败")
	if state.readyFor(now.Add(5*time.Second), "fp-outage") {
		t.Fatal("same fingerprint bypassed backoff window")
	}
	if !state.readyFor(now.Add(5*time.Second), "fp-recovered") {
		t.Fatal("changed network fingerprint did not unblock immediate self-healing retry")
	}
	if !state.readyFor(now.Add(30*time.Second), "fp-outage") {
		t.Fatal("retry window did not expire")
	}
}
