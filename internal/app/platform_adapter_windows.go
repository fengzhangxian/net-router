package app

import (
	"net/netip"

	"github.com/egoist/mygo"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"net-router/internal/network"
)

func platformWindowVibrancy() mygo.Vibrancy {
	return mygo.VibrancyAcrylic
}

// Point lookups only: do not enumerate adapters, addresses, DNS, or route
// tables while holding the publication gate. A changed LUID/up state requires
// a new snapshot on the next pass, including the offline blocking policy.
func validateHealthAdapterIdentities(snapshot network.Snapshot) error {
	for _, adapter := range snapshot.Adapters {
		luid, err := network.ResolveLUID(adapter.ID)
		if err != nil || uint64(luid) != adapter.LUID {
			return errHealthInspectionSkipped
		}
		row, err := luid.Interface()
		if err != nil || (row.OperStatus == winipcfg.IfOperStatusUp) != adapter.Up {
			return errHealthInspectionSkipped
		}
	}
	return nil
}

// managedDNSAdapterIdentity 点查台账记录的出口是否仍是同一接口实例：
// 用 ResolveLUID 直接解析适配器 ID，再读 OperStatus，不枚举任何列表。
// 接口已消失或读取失败都按“不一致”处理，由慢路径重新规划或失败关闭。
var managedDNSAdapterIdentity = func(id string, wantLUID uint64) (bool, error) {
	luid, err := network.ResolveLUID(id)
	if err != nil {
		return false, err
	}
	if uint64(luid) != wantLUID {
		return false, nil
	}
	row, err := luid.Interface()
	if err != nil {
		return false, err
	}
	return row.OperStatus == winipcfg.IfOperStatusUp, nil
}

var managedDNSAdapterOnline = func(id string) bool {
	luid, err := network.ResolveLUID(id)
	if err != nil {
		return false
	}
	row, err := luid.Interface()
	return err == nil && row.OperStatus == winipcfg.IfOperStatusUp
}

// managedDNSRouteInstalledInKernel performs a single-entry GetIpForwardEntry2
// lookup (~0.02ms) to confirm a renewed route was not dropped externally by
// DHCP or link flap before extending its publication TTL.
var managedDNSRouteInstalledInKernel = func(luid uint64, route ManagedNetworkRoute) bool {
	if luid == 0 {
		return false
	}
	prefix, err := netip.ParsePrefix(route.Prefix)
	if err != nil {
		return false
	}
	hop, err := netip.ParseAddr(route.NextHop)
	if err != nil {
		return false
	}
	_, err = winipcfg.LUID(luid).Route(prefix, hop)
	return err == nil
}
