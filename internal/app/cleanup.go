package app

import (
	"errors"
	"fmt"
	"net-router/internal/logging"
	"net-router/internal/netmon"
	"net-router/internal/network"
	"net-router/internal/storage"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type CleanupReport struct {
	IPv6GuardRestored   bool
	ForwardingRestored  bool
	RoutesRemoved       int
	StartupRemoved      bool
	MetricRestored      bool
	TargetGuardsRemoved bool
	Errors              []string
}

func CleanupNetworkState(dataRoot, executable string, snapshot network.Snapshot) (CleanupReport, error) {
	return cleanupNetworkState(dataRoot, executable, snapshot, defaultTargetGuardOperator())
}

func cleanupNetworkState(dataRoot, executable string, snapshot network.Snapshot, guardOp targetGuardOperator) (CleanupReport, error) {
	report := CleanupReport{}
	var errs []error
	// Cleanup removes machine-wide WFP filters and routes, so it may only run
	// while this process owns the shared network resources. Refuse before any
	// change instead of deleting filters another instance just installed.
	release, lockErr := holdSharedNetworkResources("清理")
	if lockErr != nil {
		report.Errors = append(report.Errors, lockErr.Error())
		return report, lockErr
	}
	defer release()
	// Stop any active in-process managed DNS listener first so live queries
	// cannot republish guards or routes while cleanup tears them down.
	netmon.StopOrphanSession()
	stopGatewayRuntime(dataRoot)
	cleanupGatewayOrphanState()
	if stopErr := stopManagedDNSRuntime(dataRoot); stopErr != nil {
		report.Errors = append(report.Errors, "停止受管 DNS 监听失败："+stopErr.Error())
		errs = append(errs, stopErr)
	}
	// Target guards are persistent firewall filters; removing the application
	// must release them before removing dedicated routes, under the same
	// publication gate. If releasing guards fails, keep the routes so targets
	// are not blackholed by orphaned WFP blocks.
	if unlockPub, pubErr := LockManagedDNSPublication(10 * time.Second); pubErr != nil {
		report.Errors = append(report.Errors, "移除目标断线保护失败："+pubErr.Error())
		errs = append(errs, pubErr)
	} else {
		func() {
			defer unlockPub()
			if err := releaseTargetGuards(dataRoot, guardOp); err != nil && !errors.Is(err, os.ErrNotExist) {
				report.Errors = append(report.Errors, "移除目标断线保护失败："+err.Error())
				errs = append(errs, err)
				return
			}
			report.TargetGuardsRemoved = true
			removed, routeErr := removeManagedRoutes(dataRoot, snapshot)
			report.RoutesRemoved = removed
			if routeErr != nil {
				report.Errors = append(report.Errors, routeErr.Error())
				errs = append(errs, routeErr)
			}
		}()
	}
	if err := reconcileIPv6EgressGuard(dataRoot, false, nil, platformIPv6EgressOps()); err != nil {
		report.Errors = append(report.Errors, err.Error())
		errs = append(errs, err)
	} else {
		report.IPv6GuardRestored = true
	}
	_, exists, err := loadForwardingGuardState(filepath.Join(dataRoot, forwardingGuardFileName))
	if err != nil && !errors.Is(err, errStateQuarantined) {
		report.Errors = append(report.Errors, err.Error())
		errs = append(errs, err)
	}
	if exists {
		if err = reconcileForwardingGuard(dataRoot, false, network.Adapter{}, physicalForwarding); err != nil {
			report.Errors = append(report.Errors, err.Error())
			errs = append(errs, err)
		} else {
			report.ForwardingRestored = true
		}
	}
	if restored, metricErr := restoreOriginalMetric(dataRoot, snapshot); metricErr != nil {
		report.Errors = append(report.Errors, metricErr.Error())
		// A skipped restore is reported but never fails the cleanup: the other
		// steps already ran, and an uninstall must not abort on a damaged backup.
		if !errors.Is(metricErr, errMetricRestoreSkipped) {
			errs = append(errs, metricErr)
		}
	} else {
		report.MetricRestored = restored
	}
	if executable != "" {
		startup := newPlatformStartup(executable, dataRoot)
		owned, ownErr := platformStartupOwnedBy(executable, dataRoot)
		if ownErr != nil {
			report.Errors = append(report.Errors, ownErr.Error())
			errs = append(errs, ownErr)
		} else if owned {
			if err = startup.SetEnabled(false); err != nil && !errors.Is(err, ErrElevationRequired) {
				report.Errors = append(report.Errors, err.Error())
				errs = append(errs, err)
			} else if err == nil {
				report.StartupRemoved = true
			}
		}
	}
	_ = os.Remove(filepath.Join(dataRoot, showWindowRequestFileName))
	logging.AppendRuntimeLog(dataRoot, fmt.Sprintf("清理网络状态：IPv6=%t 转发=%t 跃点=%t 路由=%d 开机任务=%t",
		report.IPv6GuardRestored, report.ForwardingRestored, report.MetricRestored, report.RoutesRemoved, report.StartupRemoved))
	return report, errors.Join(errs...)
}

// holdSharedNetworkResources makes a scoped operation a shared-resource
// writer. The GUI and the CLI already own the lock through
// acquireInstanceGuard; direct callers (tests, recovery helpers) get it here.
// The lock is never re-acquired inside individual filter writes.
func holdSharedNetworkResources(action string) (func(), error) {
	if networkResourceHeldByProcess() {
		return func() {}, nil
	}
	resource, acquired, err := acquireNetworkResourceGuard()
	if err != nil {
		return nil, fmt.Errorf("无法获取共用网络资源锁，已拒绝%s：%w", action, err)
	}
	if !acquired {
		return nil, fmt.Errorf("%w，已拒绝%s；请先关闭该实例后重试", errSharedNetworkResourcesBusy, action)
	}
	restore := installNetworkResourceState(resource, "")
	return func() {
		restore()
		resource.Close()
	}, nil
}

var errMetricRestoreSkipped = errors.New("已跳过网卡跃点还原")

// restoreOriginalMetric puts the wired adapter back to the metric it had
// before Net Router first changed it. Metric backups are saved before every
// change, so the oldest one per adapter holds the user's original value.
func restoreOriginalMetric(dataRoot string, snapshot network.Snapshot) (bool, error) {
	backups, skipped, err := (Store{Root: dataRoot}).Inventory()
	if err != nil {
		return false, err
	}
	if skipped > 0 {
		// The original value is read from the oldest backup, so a missing entry
		// would make the next-oldest value look original. Leave the metric alone
		// rather than write a value the user never had, and say why.
		return false, fmt.Errorf("%w：有 %d 个备份无法读取", errMetricRestoreSkipped, skipped)
	}
	original := map[string]Backup{}
	latest := map[string]Backup{}
	for _, backup := range backups {
		if backup.Kind != "metric" || backup.Adapter.ID == "" || backup.State != "applied" {
			continue
		}
		id := backup.Adapter.ID
		if existing, ok := original[id]; !ok || backup.ID < existing.ID {
			original[id] = backup
		}
		if existing, ok := latest[id]; !ok || backup.ID > existing.ID {
			latest[id] = backup
		}
	}
	restored := false
	var errs []error
	for id, backup := range original {
		adapter, adapterErr := snapshot.Adapter(id)
		if adapterErr != nil {
			continue
		}
		if adapter.Automatic == backup.Adapter.Automatic && adapter.Metric == backup.Adapter.Metric {
			continue
		}
		// Same rule as a manual restore: if the metric is no longer the value
		// Net Router last set, someone else changed it, so leave it alone.
		if adapter.Automatic || adapter.Metric != latest[id].AppliedMetric {
			logging.AppendRuntimeLog(dataRoot, "清理：网卡 "+adapter.Name+" 的跃点已被其他程序修改，未覆盖")
			continue
		}
		if setErr := network.DefaultNetwork().SetMetric(adapter, backup.Adapter.Metric, backup.Adapter.Automatic); setErr != nil {
			errs = append(errs, fmt.Errorf("恢复网卡 %s 跃点失败：%w", adapter.Name, setErr))
			continue
		}
		restored = true
	}
	return restored, errors.Join(errs...)
}

// releaseTargetGuards drops every persistent filter and then the publication
// ledger that justified them. Callers must hold the managed DNS publication
// gate so no answer can republish a guard while the routes disappear.
func releaseTargetGuards(dataRoot string, op targetGuardOperator) error {
	if err := cleanupTargetGuards(op); err != nil {
		return err
	}
	return os.Remove(filepath.Join(dataRoot, managedDNSPublicationFileName))
}

func recoverOrphanedNetworkState(dataRoot string) {
	scheme, err := (SchemeStore{Root: dataRoot}).Load()
	if err != nil {
		logging.AppendRuntimeLog(dataRoot, "启动恢复：方案读取失败，跳过自动清理："+err.Error())
		return
	}
	if scheme != nil && scheme.Enabled {
		return
	}
	snapshot, err := network.DefaultNetwork().Snapshot()
	if err != nil || !snapshot.Elevated {
		return
	}
	report, cleanupErr := CleanupNetworkState(dataRoot, "", snapshot)
	logging.AppendRuntimeLog(dataRoot, fmt.Sprintf("启动清理遗留网络状态：IPv6=%t 转发=%t 路由=%d err=%v",
		report.IPv6GuardRestored, report.ForwardingRestored, report.RoutesRemoved, cleanupErr))
}

func waitForCleanupMarker(path string) {
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(path)
		if err == nil && strings.TrimSpace(string(raw)) != "" {
			text := strings.TrimSpace(string(raw))
			_ = os.Remove(path)
			if strings.HasPrefix(text, "error: ") {
				fmt.Fprintln(os.Stderr, strings.TrimPrefix(text, "error: "))
				os.Exit(1)
			}
			fmt.Println(text)
			return
		}
		time.Sleep(300 * time.Millisecond)
	}
	fmt.Fprintln(os.Stderr, "等待管理员清理超时")
	os.Exit(1)
}

func writeCleanupMarker(path, text string) {
	if path == "" {
		return
	}
	// Atomic write: the waiting parent must never read a created-but-empty
	// marker and report a failed cleanup as success.
	_ = storage.WritePrivateFileAtomic(path, []byte(text))
}

func removeManagedRoutes(dataRoot string, snapshot network.Snapshot) (int, error) {
	return removeManagedRoutesWithOperator(dataRoot, snapshot, windowsManagedRouteOperator{})
}

func removeManagedRoutesWithOperator(dataRoot string, snapshot network.Snapshot, operator managedRouteForceDeleter) (int, error) {
	path := filepath.Join(dataRoot, proxyRoutesFileName)
	state := loadProxyRouteState(path)
	removed := 0
	var failed []ManagedNetworkRoute
	var errs []error
	for _, route := range state.Routes {
		if !routeInSnapshot(snapshot, route) {
			continue
		}
		if err := operator.ForceDelete(snapshot, route); err != nil {
			failed = append(failed, route)
			errs = append(errs, fmt.Errorf("删除路由 %s 失败：%w", route.Prefix, err))
			continue
		}
		removed++
	}
	if err := saveProxyRouteState(path, failed); err != nil {
		errs = append(errs, err)
	}
	return removed, errors.Join(errs...)
}
