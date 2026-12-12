//go:build darwin

package app

import (
	"net"

	"github.com/egoist/mygo"
	"net-router/internal/network"
)

func platformWindowVibrancy() mygo.Vibrancy {
	return mygo.VibrancySidebar
}

func validateHealthAdapterIdentities(snapshot network.Snapshot) error {
	netMac := network.DarwinNetwork{}
	for _, adapter := range snapshot.Adapters {
		iface, err := net.InterfaceByName(adapter.ID)
		if err != nil || uint64(iface.Index) != adapter.LUID {
			return errHealthInspectionSkipped
		}
		if adapter.Kind != "Virtual" {
			up, upErr := netMac.AdapterUp(adapter.ID)
			if upErr != nil || up != adapter.Up {
				return errHealthInspectionSkipped
			}
		}
	}
	return nil
}

var managedDNSAdapterIdentity = func(id string, wantLUID uint64) (bool, error) {
	iface, err := net.InterfaceByName(id)
	if err != nil {
		return false, err
	}
	if uint64(iface.Index) != wantLUID {
		return false, nil
	}
	return iface.Flags&net.FlagUp != 0, nil
}

var managedDNSAdapterOnline = func(id string) bool {
	up, err := (network.DarwinNetwork{}).AdapterUp(id)
	return err == nil && up
}

var managedDNSRouteInstalledInKernel = func(luid uint64, route ManagedNetworkRoute) bool {
	if luid == 0 || route.Prefix == "" {
		return false
	}
	snap, err := (network.DarwinNetwork{}).Snapshot()
	if err != nil {
		return false
	}
	return routeInSnapshot(snap, route)
}
