package app

import (
	"context"
	"sync"
	"time"
)

// 托管 DNS 快速路径每次查询都要确认 WFP 保护，而打开引擎会话并枚举过滤器
// 实测约 0.4s；并发查询各自枚举会线性排队，把 3s 查询预算耗尽后按失败关闭
// 返回 SERVFAIL。保护集只由本进程写入，因此复用最近一次枚举，任何 Replace
// 之后立即失效；单飞让同一时刻只有一个查询真正枚举，其余等待同一结果。
const targetGuardSnapshotTTL = 5 * time.Second

// 枚举失败通常意味着引擎不可用（例如未提权）；短窗口内复用失败结果，
// 避免每个并发查询都重新尝试一次。
const targetGuardSnapshotErrorTTL = time.Second

var targetGuardSnapshotCache struct {
	mu             sync.Mutex
	filters        []targetGuardFilter
	fetched        time.Time
	valid          bool
	objectsCleaned bool
	err            error
	errAt          time.Time
	inflight       chan struct{}
	// generation 在每次失效时递增：枚举期间发生保护替换时，枚举结果可能
	// 早于替换，不能写回缓存，改为重新枚举。
	generation uint64
}

// targetGuardSnapshotCachedEmpty reports whether a recent committed empty
// Replace already cleaned up all filters and the provider/sublayer so
// disabled-guard switches do 0 WFP syscalls.
func targetGuardSnapshotCachedEmpty() bool {
	cache := &targetGuardSnapshotCache
	cache.mu.Lock()
	defer cache.mu.Unlock()
	return cache.valid && cache.objectsCleaned && len(cache.filters) == 0 && time.Since(cache.fetched) < targetGuardSnapshotTTL
}

// managedDNSGuardSnapshot 只对真实 WFP 操作启用缓存：测试替身保持每次直读，
// 避免缓存跨用例串味。
func managedDNSGuardSnapshot(ctx context.Context, op targetGuardOperator) ([]targetGuardFilter, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if !isNativeTargetGuardOperator(op) {
		return op.Snapshot()
	}
	return cachedTargetGuardSnapshot(ctx, op, true)
}

func cachedTargetGuardSnapshot(ctx context.Context, op targetGuardOperator, reuseError bool) ([]targetGuardFilter, error) {
	for {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		cache := &targetGuardSnapshotCache
		cache.mu.Lock()
		if cache.valid && time.Since(cache.fetched) < targetGuardSnapshotTTL {
			filters := append([]targetGuardFilter(nil), cache.filters...)
			cache.mu.Unlock()
			return filters, nil
		}
		if reuseError && cache.err != nil && time.Since(cache.errAt) < targetGuardSnapshotErrorTTL {
			err := cache.err
			cache.mu.Unlock()
			return nil, err
		}
		if wait := cache.inflight; wait != nil {
			cache.mu.Unlock()
			if ctx == nil {
				<-wait
				continue
			}
			select {
			case <-wait:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		done := make(chan struct{})
		cache.inflight = done
		generation := cache.generation
		cache.mu.Unlock()

		filters, err := op.Snapshot()

		cache.mu.Lock()
		cache.inflight = nil
		if cache.generation != generation {
			// 枚举期间保护集已被替换：结果不可信，放行等待者后重新枚举。
			cache.mu.Unlock()
			close(done)
			continue
		}
		if err != nil {
			cache.valid = false
			cache.objectsCleaned = false
			cache.filters = nil
			cache.err = err
			cache.errAt = time.Now()
		} else {
			cache.filters = append(cache.filters[:0], filters...)
			cache.fetched = time.Now()
			cache.valid = true
			cache.objectsCleaned = false
			cache.err = nil
		}
		cache.mu.Unlock()
		close(done)
		if err != nil {
			return nil, err
		}
		return append([]targetGuardFilter(nil), filters...), nil
	}
}

// invalidateTargetGuardSnapshot 由所有保护替换调用；替换失败时同样失效，
// 下一次读取重新枚举，保持失败关闭。
func invalidateTargetGuardSnapshot() {
	cache := &targetGuardSnapshotCache
	cache.mu.Lock()
	cache.valid = false
	cache.objectsCleaned = false
	cache.filters = nil
	cache.err = nil
	cache.generation++
	cache.mu.Unlock()
}

// setTargetGuardSnapshotCache populates the cache immediately after a
// committed WFP transaction so follow-up fast-path checks hit in memory.
func setTargetGuardSnapshotCache(filters []targetGuardFilter) {
	cache := &targetGuardSnapshotCache
	cache.mu.Lock()
	cache.filters = append(cache.filters[:0], filters...)
	cache.fetched = time.Now()
	cache.valid = true
	cache.objectsCleaned = len(filters) == 0
	cache.err = nil
	cache.generation++
	cache.mu.Unlock()
}
