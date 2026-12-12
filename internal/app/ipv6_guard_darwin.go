//go:build darwin

package app

import "net-router/internal/network"

func platformIPv6EgressOps() ipv6EgressGuardOps {
	netMac := network.DarwinNetwork{}
	return ipv6EgressGuardOps{
		List:                    netMac.IPv6Routes,
		Add:                     netMac.AddRoute,
		Delete:                  netMac.DeleteRoute,
		ReadIgnoreDefaultRoutes: netMac.IPv6IgnoreDefaultRoutes,
		SetIgnoreDefaultRoutes:  netMac.SetIPv6IgnoreDefaultRoutes,
		HasAdapter: func(id string) bool {
			up, err := netMac.AdapterUp(id)
			return err == nil && up
		},
	}
}
