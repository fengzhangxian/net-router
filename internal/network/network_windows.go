package network

import (
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"net/netip"
	"sort"
)

type WindowsNetwork struct{}

func (WindowsNetwork) Snapshot() (Snapshot, error) {
	s := Snapshot{Elevated: windows.GetCurrentProcessToken().IsElevated()}
	list, err := winipcfg.GetAdaptersAddresses(windows.AF_INET, winipcfg.GAAFlagIncludeAllInterfaces)
	if err != nil {
		return s, err
	}
	addresses, err := winipcfg.GetUnicastIPAddressTable(windows.AF_INET)
	if err != nil {
		return s, err
	}
	byLUID := map[winipcfg.LUID]Adapter{}
	for _, native := range list {
		id, err := native.LUID.GUID()
		if err != nil {
			return s, err
		}
		a := Adapter{ID: id.String(), Name: native.FriendlyName(), Description: native.Description(), Index: native.IfIndex, LUID: uint64(native.LUID), Up: native.OperStatus == winipcfg.IfOperStatusUp, Metric: native.Ipv4Metric, MTU: native.MTU, Kind: "Virtual"}
		if native.IfType == winipcfg.IfTypeEthernetCSMACD {
			a.Kind = "Ethernet"
		}
		if native.IfType == winipcfg.IfTypeIEEE80211 {
			a.Kind = "Wi-Fi"
		}
		device, deviceErr := native.LUID.Interface()
		if deviceErr != nil || device.InterfaceAndOperStatusFlags&winipcfg.IAOSFHardwareInterface == 0 {
			a.Kind = "Virtual"
		}
		if IsVPN(a.Name + " " + a.Description) {
			a.Kind = "Virtual"
		}
		row, x := native.LUID.IPInterface(windows.AF_INET)
		if x == nil {
			a.Metric = row.Metric
			a.Automatic = row.UseAutomaticMetric
		}
		for _, ip := range addresses {
			if ip.InterfaceLUID == native.LUID {
				a.Addresses = append(a.Addresses, netip.PrefixFrom(ip.Address.Addr(), int(ip.OnLinkPrefixLength)).String())
			}
		}
		dns, x := native.LUID.DNS()
		if x == nil {
			for _, ip := range dns {
				a.DNS = append(a.DNS, ip.String())
			}
		}
		sort.Strings(a.Addresses)
		sort.Strings(a.DNS)
		s.Adapters = append(s.Adapters, a)
		byLUID[native.LUID] = a
	}
	routes, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return s, err
	}
	for _, r := range routes {
		a, ok := byLUID[r.InterfaceLUID]
		if !ok {
			continue
		}
		s.Routes = append(s.Routes, Route{InterfaceID: a.ID, InterfaceName: a.Name, LUID: uint64(r.InterfaceLUID), Prefix: r.DestinationPrefix.Prefix().String(), NextHop: r.NextHop.Addr().String(), Metric: r.Metric, Protocol: uint32(r.Protocol)})
	}
	sort.Slice(s.Adapters, func(i, j int) bool {
		if (s.Adapters[i].Kind == "Virtual") != (s.Adapters[j].Kind == "Virtual") {
			return s.Adapters[i].Kind != "Virtual"
		}
		return s.Adapters[i].Index < s.Adapters[j].Index
	})
	sort.Slice(s.Routes, func(i, j int) bool {
		if s.Routes[i].Key() == s.Routes[j].Key() {
			return s.Routes[i].Metric < s.Routes[j].Metric
		}
		return s.Routes[i].Key() < s.Routes[j].Key()
	})
	return s, nil
}

func ResolveLUID(id string) (winipcfg.LUID, error) {
	guid, err := windows.GUIDFromString(id)
	if err != nil {
		return 0, err
	}
	return winipcfg.LUIDFromGUID(&guid)
}

func (WindowsNetwork) SetMetric(a Adapter, metric uint32, automatic bool) error {
	luid, err := ResolveLUID(a.ID)
	if err != nil {
		return err
	}
	row, err := luid.IPInterface(windows.AF_INET)
	if err != nil {
		return err
	}
	row.UseAutomaticMetric = automatic
	row.Metric = metric
	row.SitePrefixLength = 0
	return row.Set()
}

func (WindowsNetwork) AddRoute(r Route) error {
	luid, err := ResolveLUID(r.InterfaceID)
	if err != nil {
		return err
	}
	prefix, err := netip.ParsePrefix(r.Prefix)
	if err != nil {
		return err
	}
	hop, err := netip.ParseAddr(r.NextHop)
	if err != nil {
		return err
	}
	row := winipcfg.MibIPforwardRow2{}
	row.Init()
	row.InterfaceLUID = luid
	row.Metric = r.Metric
	row.Protocol = winipcfg.RouteProtocol(3)
	if err = row.DestinationPrefix.SetPrefix(prefix); err != nil {
		return err
	}
	if err = row.NextHop.SetAddr(hop); err != nil {
		return err
	}
	return row.Create()
}

func (WindowsNetwork) DeleteRoute(r Route) error {
	luid, err := ResolveLUID(r.InterfaceID)
	if err != nil {
		return err
	}
	prefix, err := netip.ParsePrefix(r.Prefix)
	if err != nil {
		return err
	}
	hop, err := netip.ParseAddr(r.NextHop)
	if err != nil {
		return err
	}
	return luid.DeleteRoute(prefix, hop)
}
