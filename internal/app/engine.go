package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"net-router/internal/network"
	"os"
	"path/filepath"
)

type Engine struct {
	Net   network.Network
	Store Store
}

// ErrPreviewStale marks a plan whose snapshot no longer matches the live
// network. A startup apply retries it instead of backing off, because the plan
// is rebuilt from a fresh snapshot on the next pass.
var ErrPreviewStale = errors.New("网卡或路由已变化，请重新生成预览")

func (e Engine) ApplyAdapterMetric(adapterID string, desired uint32) error {
	snapshot, err := e.Net.Snapshot()
	if err != nil {
		return err
	}
	if !snapshot.Elevated {
		return errors.New("需要管理员权限")
	}
	adapter, err := snapshot.Adapter(adapterID)
	if err != nil {
		return err
	}
	if !adapter.Up {
		return errors.New("主线路网卡尚未连接")
	}
	if network.IsTunnel(adapter) || adapter.Loopback || adapter.Kind == "Virtual" {
		return errors.New("不能把 VPN 或代理虚拟网卡设为默认线路")
	}
	if !adapter.Automatic && adapter.Metric == desired {
		return nil
	}
	backup := newBackup("metric")
	backup.Adapter = adapter
	backup.AppliedMetric = desired
	if err = e.Store.Save(backup); err != nil {
		return fmt.Errorf("备份失败，未执行变更：%w", err)
	}
	if err = e.Net.SetMetric(adapter, desired, false); err != nil {
		backup.State = "failed"
		return errors.Join(err, e.Store.Save(backup))
	}
	verified, err := e.Net.Snapshot()
	if err != nil {
		recovery := e.Net.SetMetric(adapter, adapter.Metric, adapter.Automatic)
		if recovery == nil {
			backup.State = "restored"
		} else {
			backup.State = "failed"
		}
		return errors.Join(err, recovery, e.Store.Save(backup))
	}
	actual, err := verified.Adapter(adapterID)
	if err != nil {
		recovery := e.Net.SetMetric(adapter, adapter.Metric, adapter.Automatic)
		if recovery == nil {
			backup.State = "restored"
		} else {
			backup.State = "failed"
		}
		return errors.Join(err, recovery, e.Store.Save(backup))
	}
	metricMismatch := actual.Automatic || actual.Metric != desired
	if isDarwinSystemNetwork(e.Net) {
		// macOS ranks adapters via service order (always Automatic=true, Metric=order*10).
		metricMismatch = actual.Metric > adapter.Metric
	}
	if metricMismatch {
		recovery := e.Net.SetMetric(adapter, adapter.Metric, adapter.Automatic)
		if recovery == nil {
			backup.State = "restored"
		} else {
			backup.State = "failed"
		}
		return errors.Join(errors.New("跃点数读回校验失败"), recovery, e.Store.Save(backup))
	}
	backup.State = "applied"
	return e.Store.Save(backup)
}

func (e Engine) ApplyPriority(p network.PriorityPlan) error {
	now, err := e.Net.Snapshot()
	if err != nil {
		return err
	}
	if !now.Elevated {
		return errors.New("请先通过窗口按钮请求管理员权限")
	}
	fresh, err := network.MakePriorityPlan(now, p.Wired.ID, p.Wifi.ID)
	if err != nil {
		return err
	}
	if fresh.AlreadyApplied {
		return nil
	}
	if fresh.Fingerprint != p.Fingerprint {
		return ErrPreviewStale
	}
	b := newBackup("metric")
	b.Adapter = p.Wired
	b.AppliedMetric = p.Desired
	if err = e.Store.Save(b); err != nil {
		return fmt.Errorf("备份失败，未执行变更：%w", err)
	}
	err = e.Net.SetMetric(p.Wired, p.Desired, false)
	if err == nil {
		var actual network.Snapshot
		actual, err = e.Net.Snapshot()
		if err == nil {
			a, x := actual.Adapter(p.Wired.ID)
			if x != nil {
				err = x
			} else if !isDarwinSystemNetwork(e.Net) && (a.Metric != p.Desired || a.Automatic) {
				err = errors.New("跃点数读回校验失败")
			}
			if err == nil {
				if _, x := network.MakePriorityPlan(actual, p.Wired.ID, p.Wifi.ID); x != nil {
					err = x
				}
			}
		}
	}
	if err != nil {
		recovery := e.Net.SetMetric(p.Wired, p.Wired.Metric, p.Wired.Automatic)
		if recovery == nil {
			b.State = "restored"
			recovery = e.Store.Save(b)
		}
		return errors.Join(err, recovery)
	}
	b.State = "applied"
	if err = e.Store.Save(b); err != nil {
		return fmt.Errorf("网络变更已生效，但记录更新失败；请使用备份 %s 恢复：%w", b.ID, err)
	}
	return nil
}

func (e Engine) AddRoute(r network.Route) error {
	s, err := e.Net.Snapshot()
	if err != nil {
		return err
	}
	if !s.Elevated {
		return errors.New("需要管理员权限")
	}
	if err = network.ValidateRoute(s, r); err != nil {
		return err
	}
	a, _ := s.Adapter(r.InterfaceID)
	r.LUID = a.LUID
	r.InterfaceName = a.Name
	r.Protocol = 3
	for _, old := range s.Routes {
		if old.Key() == r.Key() {
			return errors.New("路由已存在；保留原路由，未执行覆盖")
		}
	}
	b := newBackup("route")
	b.Adapter = a
	b.Route = &r
	if err = e.Store.Save(b); err != nil {
		return err
	}
	if err = e.Net.AddRoute(r); err != nil {
		b.State = "failed"
		return errors.Join(err, e.Store.Save(b))
	}
	actual, x := e.Net.Snapshot()
	if x != nil {
		recovery := e.Net.DeleteRoute(r)
		b.State = "failed"
		return errors.Join(fmt.Errorf("已添加专属路由，但状态读取失败：%w", x), recovery, e.Store.Save(b))
	}
	found := false
	darwinNet := isDarwinSystemNetwork(e.Net)
	for _, added := range actual.Routes {
		if added.Key() != r.Key() {
			continue
		}
		if darwinNet || (added.Metric == r.Metric && added.Protocol == r.Protocol) {
			found = true
			break
		}
	}
	if !found {
		recovery := e.Net.DeleteRoute(r)
		b.State = "failed"
		return errors.Join(errors.New("添加后路由回读不一致，已尝试回滚"), recovery, e.Store.Save(b))
	}
	b.State = "applied"
	return e.Store.Save(b)
}

func (e Engine) Restore(id string) error {
	entries, err := e.Store.List()
	if err != nil {
		return err
	}
	var b *Backup
	for i := range entries {
		if entries[i].ID == id {
			b = &entries[i]
			break
		}
	}
	if b == nil {
		// List skips unreadable entries, so distinguish "damaged" from "already
		// restored" instead of telling the user to pick another backup.
		if raw, readErr := os.ReadFile(filepath.Join(e.Store.Root, id+".json")); readErr == nil {
			var probe Backup
			if json.Unmarshal(raw, &probe) != nil || probe.ID != id || probe.Version != 1 {
				return errors.New("所选备份文件已损坏，无法恢复")
			}
		}
		return errors.New("请选择尚未恢复的备份")
	}
	if b.State == "restored" || b.State == "failed" {
		return errors.New("请选择尚未恢复的备份")
	}
	s, err := e.Net.Snapshot()
	if err != nil {
		return err
	}
	if !s.Elevated {
		return errors.New("需要管理员权限")
	}
	a, err := s.Adapter(b.Adapter.ID)
	if err != nil {
		return err
	}
	switch b.Kind {
	case "metric":
		if a.Metric == b.Adapter.Metric && a.Automatic == b.Adapter.Automatic {
			break
		}
		darwinNet := isDarwinSystemNetwork(e.Net)
		if !darwinNet && (a.Automatic || a.Metric != b.AppliedMetric) {
			return errors.New("当前设置已被其他程序改变，请先核实，未覆盖现状")
		}
		if err = e.Net.SetMetric(a, b.Adapter.Metric, b.Adapter.Automatic); err != nil {
			return err
		}
		verified, x := e.Net.Snapshot()
		if x != nil {
			return x
		}
		v, x := verified.Adapter(a.ID)
		if x != nil {
			return x
		}
		if !darwinNet && (v.Automatic != b.Adapter.Automatic || (!v.Automatic && v.Metric != b.Adapter.Metric)) {
			return errors.New("恢复后读回不一致")
		}
	case "route":
		if b.Route == nil {
			return errors.New("路由备份缺失")
		}
		darwinNet := isDarwinSystemNetwork(e.Net)
		for _, r := range s.Routes {
			if r.Key() == b.Route.Key() {
				if !darwinNet && (r.Metric != b.Route.Metric || r.Protocol != b.Route.Protocol) {
					return errors.New("路由已被其他程序修改，未删除")
				}
				if err = e.Net.DeleteRoute(r); err != nil {
					return err
				}
				break
			}
		}
		verified, x := e.Net.Snapshot()
		if x != nil {
			return x
		}
		for _, r := range verified.Routes {
			if r.Key() == b.Route.Key() {
				return errors.New("路由删除后仍然存在，请刷新核对")
			}
		}
	default:
		return errors.New("不支持的备份类型")
	}
	b.State = "restored"
	return e.Store.Save(*b)
}
