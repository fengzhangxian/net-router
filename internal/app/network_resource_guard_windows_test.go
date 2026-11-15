package app

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"net-router/internal/network"
)

// useTestNetworkResourceMutex points the shared-resource lock at a unique name
// so a real Net Router running on the developer machine cannot make these
// tests read-only.
func useTestNetworkResourceMutex(t *testing.T) string {
	t.Helper()
	name := fmt.Sprintf(`Local\NetRouter-Test-Resources-%d-%d`, os.Getpid(), time.Now().UnixNano())
	previous := networkResourceMutexName
	networkResourceMutexName = name
	t.Cleanup(func() { networkResourceMutexName = previous })
	return name
}

func TestInstanceNetworkResourceGuardAcquireReleaseAndTimeout(t *testing.T) {
	name := fmt.Sprintf(`Local\NetRouter-Test-Resources-%d-%d`, os.Getpid(), time.Now().UnixNano())
	first, acquired, err := acquireNetworkResourceGuardWithin(name, 0)
	if err != nil || !acquired || first == nil {
		t.Fatalf("first acquire = (%v, %t, %v), want acquired", first, acquired, err)
	}
	if second, acquired, err := acquireNetworkResourceGuardWithin(name, 0); err != nil || acquired || second != nil {
		t.Fatalf("second acquire = (%v, %t, %v), want refused without error", second, acquired, err)
	}
	started := time.Now()
	if guard, acquired, err := acquireNetworkResourceGuardWithin(name, 80*time.Millisecond); err != nil || acquired || guard != nil {
		t.Fatalf("timeout acquire = (%v, %t, %v), want refused after waiting", guard, acquired, err)
	}
	if elapsed := time.Since(started); elapsed < 50*time.Millisecond {
		t.Fatalf("timeout acquire returned after %v, want it to wait for the timeout", elapsed)
	}
	first.Close()
	third, acquired, err := acquireNetworkResourceGuardWithin(name, 0)
	if err != nil || !acquired || third == nil {
		t.Fatalf("acquire after Close = (%v, %t, %v), want acquired", third, acquired, err)
	}
	third.Close()
	fourth, acquired, err := acquireNetworkResourceGuardWithin(name, 0)
	if err != nil || !acquired {
		t.Fatalf("released mutex must be reusable: (%t, %v)", acquired, err)
	}
	fourth.Close()
}

// TestInstanceNetworkResourceGuardSeparatesDataDirectories runs the second
// instance in a child process: two live processes (not two goroutines) are the
// real scenario the shared lock protects.
func TestInstanceNetworkResourceGuardSeparatesDataDirectories(t *testing.T) {
	useTestNetworkResourceMutex(t)
	if networkResourceHeldByProcess() {
		t.Fatal("shared resource state leaked from an earlier test in this process")
	}
	rootA, rootB := t.TempDir(), t.TempDir()
	if instanceKey(rootA) == instanceKey(rootB) {
		t.Fatal("temporary data directories must map to different instance keys")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestInstanceNetworkResourceGuardHelperProcess$", "-test.v")
	cmd.Env = append(os.Environ(),
		"NETROUTER_RESOURCE_HELPER=1",
		"NETROUTER_RESOURCE_MUTEX="+networkResourceMutexName,
		"NETROUTER_RESOURCE_ROOT="+rootA,
	)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stopped := false
	t.Cleanup(func() {
		if stopped {
			return
		}
		_ = stdin.Close()
		_ = cmd.Wait()
	})
	ready := make(chan error, 1)
	go func() {
		reader := bufio.NewReader(stdout)
		for {
			line, readErr := reader.ReadString('\n')
			if strings.Contains(line, "HELPER_READY") {
				ready <- nil
				return
			}
			if readErr != nil {
				ready <- fmt.Errorf("helper exited before ready (%q): %w", strings.TrimSpace(line), readErr)
				return
			}
		}
	}()
	select {
	case err := <-ready:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("helper process did not report readiness")
	}

	// The same data directory stays exclusive exactly as before.
	if duplicate, acquired, err := acquireInstanceGuard(rootA); err != nil || acquired || duplicate != nil {
		t.Fatalf("same data directory guard = (%v, %t, %v), want refused", duplicate, acquired, err)
	}
	// A different data directory is allowed to start, but only read-only.
	second, acquired, err := acquireInstanceGuard(rootB)
	if err != nil || !acquired || second == nil {
		t.Fatalf("second data directory guard = (%v, %t, %v), want acquired read-only", second, acquired, err)
	}
	if second.resource != nil {
		second.Close()
		t.Fatal("second data directory must not own the shared network resources")
	}
	if !strings.Contains(second.readOnly, "另一个 Net Router 实例正在管理共用网络资源") {
		second.Close()
		t.Fatalf("read-only reason = %q, want the shared-resource message", second.readOnly)
	}
	if _, err := ReconcileTargetGuards(network.Snapshot{Elevated: true}, nil, nil); err == nil || !strings.Contains(err.Error(), "仅可查看") {
		second.Close()
		t.Fatalf("ReconcileTargetGuards = %v, want a read-only refusal", err)
	}
	second.Close()

	_ = stdin.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("helper process exit: %v", err)
	}
	stopped = true

	// Process exit (not a graceful Close) is what releases the lock in reality;
	// the helper closes on stdin EOF, so the next instance must get it.
	third, acquired, err := acquireInstanceGuard(rootB)
	if err != nil || !acquired || third == nil {
		t.Fatalf("guard after helper exit = (%v, %t, %v), want acquired", third, acquired, err)
	}
	if third.resource == nil {
		third.Close()
		t.Fatal("shared network resources were not released when the owning process exited")
	}
	third.Close()
}

func TestInstanceNetworkResourceGuardHelperProcess(t *testing.T) {
	if os.Getenv("NETROUTER_RESOURCE_HELPER") != "1" {
		t.Skip("helper process for TestInstanceNetworkResourceGuardSeparatesDataDirectories")
	}
	networkResourceMutexName = os.Getenv("NETROUTER_RESOURCE_MUTEX")
	guard, acquired, err := acquireInstanceGuard(os.Getenv("NETROUTER_RESOURCE_ROOT"))
	if err != nil || !acquired {
		fmt.Printf("HELPER_ERROR err=%v acquired=%t\n", err, acquired)
		os.Exit(1)
	}
	fmt.Println("HELPER_READY")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	guard.Close()
	os.Exit(0)
}

func TestCleanupRefusesWhenSharedNetworkResourceHeld(t *testing.T) {
	useTestNetworkResourceMutex(t)
	if networkResourceHeldByProcess() {
		t.Fatal("shared resource state leaked from an earlier test in this process")
	}
	holder, acquired, err := acquireNetworkResourceGuard()
	if err != nil || !acquired {
		t.Fatalf("holder acquire = (%t, %v), want acquired", acquired, err)
	}
	defer holder.Close()
	op := &fakeTargetGuardOperator{filters: []targetGuardFilter{{RuleID: "held-by-other-instance"}}}
	report, err := cleanupNetworkState(t.TempDir(), "", network.Snapshot{}, op)
	if err == nil {
		t.Fatal("cleanup must refuse while another instance owns the shared network resources")
	}
	if !strings.Contains(err.Error(), "另一个 Net Router 实例正在管理共用网络资源") || !strings.Contains(err.Error(), "已拒绝清理") {
		t.Fatalf("cleanup error = %q, want the shared-resource refusal", err)
	}
	if op.writes != 0 {
		t.Fatalf("filter writes = %d, want 0: cleanup must not touch filters of another instance", op.writes)
	}
	if len(op.filters) != 1 {
		t.Fatalf("filters = %d, want the holder's filter left in place", len(op.filters))
	}
	if report.TargetGuardsRemoved {
		t.Fatal("refused cleanup must not report removed target guards")
	}
}

func TestTargetGuardRefusesWriteWithoutSharedNetworkResource(t *testing.T) {
	useTestNetworkResourceMutex(t)
	if networkResourceHeldByProcess() {
		t.Fatal("shared resource state leaked from an earlier test in this process")
	}
	restore := installNetworkResourceState(nil, readOnlyNetworkResourceMessage)
	defer restore()
	if _, err := ReconcileTargetGuards(network.Snapshot{Elevated: true}, nil, nil); err == nil || !strings.Contains(err.Error(), "仅可查看") {
		t.Fatalf("ReconcileTargetGuards = %v, want the read-only refusal", err)
	}
	if err := CleanupTargetGuards(); err == nil || !strings.Contains(err.Error(), "仅可查看") {
		t.Fatalf("CleanupTargetGuards = %v, want the read-only refusal", err)
	}
	if err := requireNetworkResourceWriter(); err == nil {
		t.Fatal("read-only process must not be allowed to write shared network resources")
	}
	holder, acquired, err := acquireNetworkResourceGuard()
	if err != nil || !acquired {
		t.Fatalf("holder acquire = (%t, %v), want acquired", acquired, err)
	}
	grant := installNetworkResourceState(holder, "")
	defer func() {
		grant()
		holder.Close()
	}()
	if err := requireNetworkResourceWriter(); err != nil {
		t.Fatalf("writer check after acquiring the lock = %v, want nil", err)
	}
}

func TestSharedNetworkResourceNoticeFollowsProcessState(t *testing.T) {
	if notice := sharedNetworkResourceNotice(); notice != "" {
		t.Fatalf("notice before any state = %q, want empty", notice)
	}
	restore := installNetworkResourceState(nil, readOnlyNetworkResourceMessage)
	if notice := sharedNetworkResourceNotice(); notice != readOnlyNetworkResourceMessage {
		t.Fatalf("notice while read-only = %q, want the read-only message", notice)
	}
	restore()

	holder := &networkResourceGuard{}
	restore = installNetworkResourceState(holder, readOnlyNetworkResourceMessage)
	defer restore()
	if notice := sharedNetworkResourceNotice(); notice != "" {
		t.Fatalf("notice as writer = %q, want empty even with a stale read-only reason", notice)
	}
}
