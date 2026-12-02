//go:build windows

package app

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// countingGuardNative 复用真实替身的其余方法，只接管枚举以统计调用次数、
// 注入错误或阻塞，验证托管 DNS 快速路径的缓存行为。
type countingGuardNative struct {
	*fakeTargetGuardNative
	mu        sync.Mutex
	listCalls int
	err       error
	block     chan struct{}
	started   chan struct{}
}

func (c *countingGuardNative) List(uintptr) ([]tgEntry, error) {
	c.mu.Lock()
	c.listCalls++
	block, started := c.block, c.started
	c.mu.Unlock()
	if started != nil {
		select {
		case started <- struct{}{}:
		default:
		}
	}
	if block != nil {
		<-block
	}
	if c.err != nil {
		return nil, c.err
	}
	return append([]tgEntry(nil), c.filters...), nil
}

func (c *countingGuardNative) calls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.listCalls
}

func newCountingGuard(t *testing.T) (*countingGuardNative, windowsTargetGuardOperator) {
	t.Helper()
	invalidateTargetGuardSnapshot()
	t.Cleanup(invalidateTargetGuardSnapshot)
	native := &countingGuardNative{fakeTargetGuardNative: &fakeTargetGuardNative{}}
	return native, windowsTargetGuardOperator{Native: native}
}

func TestTargetGuardSnapshotCacheReuseAndInvalidate(t *testing.T) {
	native, op := newCountingGuard(t)
	if _, err := managedDNSGuardSnapshot(context.Background(), op); err != nil {
		t.Fatal(err)
	}
	if _, err := managedDNSGuardSnapshot(context.Background(), op); err != nil {
		t.Fatal(err)
	}
	if got := native.calls(); got != 1 {
		t.Fatalf("TTL 内应复用枚举，实际枚举 %d 次", got)
	}
	invalidateTargetGuardSnapshot()
	if _, err := managedDNSGuardSnapshot(context.Background(), op); err != nil {
		t.Fatal(err)
	}
	if got := native.calls(); got != 2 {
		t.Fatalf("失效后应重新枚举，实际枚举 %d 次", got)
	}
}

func TestTargetGuardSnapshotCacheSingleFlight(t *testing.T) {
	native, op := newCountingGuard(t)
	release := make(chan struct{})
	started := make(chan struct{}, 8)
	native.block, native.started = release, started

	const callers = 8
	var wg sync.WaitGroup
	wg.Add(callers)
	for i := 0; i < callers; i++ {
		go func() {
			defer wg.Done()
			if _, err := managedDNSGuardSnapshot(context.Background(), op); err != nil {
				t.Errorf("snapshot: %v", err)
			}
		}()
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("枚举未开始")
	}
	// 让其余调用方进入等待，再放行唯一一次枚举。
	time.Sleep(100 * time.Millisecond)
	close(release)
	wg.Wait()
	if got := native.calls(); got != 1 {
		t.Fatalf("并发调用应合并为一次枚举，实际 %d 次", got)
	}
}

func TestTargetGuardSnapshotCacheErrorCooldown(t *testing.T) {
	native, op := newCountingGuard(t)
	native.err = errors.New("engine unavailable")
	if _, err := managedDNSGuardSnapshot(context.Background(), op); err == nil {
		t.Fatal("应返回枚举错误")
	}
	if _, err := managedDNSGuardSnapshot(context.Background(), op); err == nil {
		t.Fatal("应复用枚举错误")
	}
	if got := native.calls(); got != 1 {
		t.Fatalf("错误窗口内不应重复枚举，实际 %d 次", got)
	}
	invalidateTargetGuardSnapshot()
	if _, err := managedDNSGuardSnapshot(context.Background(), op); err == nil {
		t.Fatal("失效后仍应返回枚举错误")
	}
	if got := native.calls(); got != 2 {
		t.Fatalf("失效后应重新尝试枚举，实际 %d 次", got)
	}
}

func TestTargetGuardSnapshotCacheDiscardsEnumerationAcrossReplace(t *testing.T) {
	native, op := newCountingGuard(t)
	release := make(chan struct{})
	started := make(chan struct{}, 8)
	native.block, native.started = release, started

	result := make(chan error, 1)
	go func() {
		_, err := managedDNSGuardSnapshot(context.Background(), op)
		result <- err
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("枚举未开始")
	}
	// 枚举进行中保护集被替换：旧结果不得写回缓存，调用方应重新枚举。
	invalidateTargetGuardSnapshot()
	close(release)
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("等待枚举结果超时")
	}
	if got := native.calls(); got != 2 {
		t.Fatalf("替换后应重新枚举，实际 %d 次", got)
	}
}

func TestTargetGuardSnapshotBypassesCacheForFakeOperator(t *testing.T) {
	invalidateTargetGuardSnapshot()
	t.Cleanup(invalidateTargetGuardSnapshot)
	op := &countingFakeOperator{}
	if _, err := managedDNSGuardSnapshot(context.Background(), op); err != nil {
		t.Fatal(err)
	}
	if _, err := managedDNSGuardSnapshot(context.Background(), op); err != nil {
		t.Fatal(err)
	}
	if op.snapshots != 2 {
		t.Fatalf("测试替身应每次直读，实际 %d 次", op.snapshots)
	}
}

func TestTargetGuardSnapshotCacheContextCancelUnblocksWaiter(t *testing.T) {
	native, op := newCountingGuard(t)
	release := make(chan struct{})
	started := make(chan struct{}, 4)
	native.block, native.started = release, started
	defer close(release)

	go func() {
		_, _ = managedDNSGuardSnapshot(context.Background(), op)
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("枚举未开始")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := managedDNSGuardSnapshot(ctx, op); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiter error = %v, want DeadlineExceeded", err)
	}
}

type commitHookGuardNative struct {
	*fakeTargetGuardNative
	onCommit func()
}

func (c *commitHookGuardNative) Commit(h uintptr) error {
	if c.onCommit != nil {
		c.onCommit()
	}
	return c.fakeTargetGuardNative.Commit(h)
}

func TestTargetGuardReplaceInvalidatesBeforeCommit(t *testing.T) {
	invalidateTargetGuardSnapshot()
	t.Cleanup(invalidateTargetGuardSnapshot)
	base := &fakeTargetGuardNative{}
	var cacheValidDuringCommit bool
	var genBeforeCommit, genDuringCommit uint64
	native := &commitHookGuardNative{
		fakeTargetGuardNative: base,
		onCommit: func() {
			targetGuardSnapshotCache.mu.Lock()
			cacheValidDuringCommit = targetGuardSnapshotCache.valid
			genDuringCommit = targetGuardSnapshotCache.generation
			targetGuardSnapshotCache.mu.Unlock()
		},
	}
	op := windowsTargetGuardOperator{Native: native}
	if _, err := managedDNSGuardSnapshot(context.Background(), op); err != nil {
		t.Fatal(err)
	}
	targetGuardSnapshotCache.mu.Lock()
	genBeforeCommit = targetGuardSnapshotCache.generation
	targetGuardSnapshotCache.mu.Unlock()

	if err := op.Replace(nil); err != nil {
		t.Fatal(err)
	}
	if cacheValidDuringCommit {
		t.Fatal("snapshot cache was still valid when WFP Commit started")
	}
	if genDuringCommit <= genBeforeCommit {
		t.Fatalf("generation did not advance before Commit: before=%d during=%d", genBeforeCommit, genDuringCommit)
	}
}

type countingFakeOperator struct{ snapshots int }

func (o *countingFakeOperator) Snapshot() ([]targetGuardFilter, error) {
	o.snapshots++
	return nil, nil
}
func (o *countingFakeOperator) Replace([]targetGuardFilter) error { return nil }
