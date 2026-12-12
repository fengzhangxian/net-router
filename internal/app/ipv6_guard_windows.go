package app

import (
	"errors"

	"golang.org/x/sys/windows"
	"net-router/internal/network"
)

func platformIPv6EgressOps() ipv6EgressGuardOps {
	return windowsIPv6EgressOps()
}

func windowsIPv6EgressOps() ipv6EgressGuardOps {
	netWin := network.WindowsNetwork{}
	return ipv6EgressGuardOps{
		List:                    netWin.IPv6Routes,
		Add:                     netWin.AddRoute,
		Delete:                  netWin.DeleteRoute,
		ReadIgnoreDefaultRoutes: netWin.IPv6IgnoreDefaultRoutes,
		SetIgnoreDefaultRoutes:  netWin.SetIPv6IgnoreDefaultRoutes,
		ReadRouterDiscovery:     netWin.IPv6RouterDiscovery,
		SetRouterDiscovery:      netWin.SetIPv6RouterDiscovery,
		// Restoring a default route fails on an adapter that is gone or down
		// (after undocking, or while a wireless link reconnects). Both cases
		// re-learn their defaults when the interface returns, so the guard
		// clears the record instead of failing every sync during the outage.
		HasAdapter: func(id string) bool {
			up, err := netWin.AdapterUp(id)
			if err != nil {
				if errors.Is(err, windows.ERROR_NOT_FOUND) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND) ||
					errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
					return false
				}
				return true
			}
			return up
		},
	}
}
