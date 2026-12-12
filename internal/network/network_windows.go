package network

import (
	"errors"
	"fmt"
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
	// Bulk-fetch interface hardware flags and IPv4 interface metrics in two
	// syscalls instead of O(N) per-adapter LUID.Interface() / LUID.IPInterface()
	// calls, and index unicast addresses by LUID to avoid O(N*M) scanning.
	hardwareByLUID := make(map[winipcfg.LUID]bool, len(list))
	guidByLUID := make(map[winipcfg.LUID]windows.GUID, len(list))
	if ifRows, ifErr := winipcfg.GetIfTable2Ex(winipcfg.MibIfEntryNormalWithoutStatistics); ifErr == nil {
		for i := range ifRows {
			r := &ifRows[i]
			hardwareByLUID[r.InterfaceLUID] = r.InterfaceAndOperStatusFlags&winipcfg.IAOSFHardwareInterface != 0
			guidByLUID[r.InterfaceLUID] = r.InterfaceGUID
		}
	}
	ipIfByLUID := make(map[winipcfg.LUID]winipcfg.MibIPInterfaceRow, len(list))
	if ipRows, ipErr := winipcfg.GetIPInterfaceTable(windows.AF_INET); ipErr == nil {
		for i := range ipRows {
			ipIfByLUID[ipRows[i].InterfaceLUID] = ipRows[i]
		}
	}
	addrByLUID := make(map[winipcfg.LUID][]string, len(list))
	for i := range addresses {
		ip := &addresses[i]
		addrByLUID[ip.InterfaceLUID] = append(addrByLUID[ip.InterfaceLUID], netip.PrefixFrom(ip.Address.Addr(), int(ip.OnLinkPrefixLength)).String())
	}

	s.Adapters = make([]Adapter, 0, len(list))
	byLUID := make(map[winipcfg.LUID]Adapter, len(list))
	for _, native := range list {
		var idStr string
		if g, ok := guidByLUID[native.LUID]; ok {
			idStr = g.String()
		} else {
			id, err := native.LUID.GUID()
			if err != nil {
				return s, err
			}
			idStr = id.String()
		}
		a := Adapter{ID: idStr, Name: native.FriendlyName(), Description: native.Description(), Index: native.IfIndex, LUID: uint64(native.LUID), Up: native.OperStatus == winipcfg.IfOperStatusUp, Metric: native.Ipv4Metric, MTU: native.MTU, Kind: "Virtual"}
		a.IfType = uint32(native.IfType)
		hardware, hasHardware := hardwareByLUID[native.LUID]
		if !hasHardware {
			device, deviceErr := native.LUID.Interface()
			hardware = deviceErr == nil && device.InterfaceAndOperStatusFlags&winipcfg.IAOSFHardwareInterface != 0
		}
		a.Kind, a.Tunnel, a.Loopback = classifyAdapter(a.IfType, hardware)
		if row, ok := ipIfByLUID[native.LUID]; ok {
			a.Metric = row.Metric
			a.Automatic = row.UseAutomaticMetric
		} else if row, x := native.LUID.IPInterface(windows.AF_INET); x == nil {
			a.Metric = row.Metric
			a.Automatic = row.UseAutomaticMetric
		}
		if addrs := addrByLUID[native.LUID]; len(addrs) > 0 {
			a.Addresses = addrs
			sort.Strings(a.Addresses)
		}
		// Read DNS servers directly from the GetAdaptersAddresses entry instead
		// of calling native.LUID.DNS() per adapter, which re-enumerates every
		// adapter in Windows (O(N^2)) and stalls Snapshot() for several seconds.
		// Preserve Windows' primary/secondary DNS preference order while deduplicating.
		seenDNS := make(map[string]bool, 4)
		for dns := native.FirstDNSServerAddress; dns != nil; dns = dns.Next {
			if ip := dns.Address.IP(); ip != nil {
				if addr, ok := netip.AddrFromSlice(ip); ok {
					value := addr.Unmap().String()
					if !seenDNS[value] {
						seenDNS[value] = true
						a.DNS = append(a.DNS, value)
					}
				}
			}
		}
		s.Adapters = append(s.Adapters, a)
		byLUID[native.LUID] = a
	}
	routes, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return s, err
	}
	s.Routes = snapshotRoutes(routes, byLUID)
	routes6, err := winipcfg.GetIPForwardTable2(windows.AF_INET6)
	if err != nil {
		return s, err
	}
	s.IPv6Routes = snapshotRoutes(routes6, byLUID)
	sort.Slice(s.Adapters, func(i, j int) bool {
		if (s.Adapters[i].Kind == "Virtual") != (s.Adapters[j].Kind == "Virtual") {
			return s.Adapters[i].Kind != "Virtual"
		}
		return s.Adapters[i].Index < s.Adapters[j].Index
	})
	sortRoutes(s.Routes)
	sortRoutes(s.IPv6Routes)
	return s, nil
}

// IPv6Routes reads only the IPv6 forward table without fetching IPv4 adapter
// metadata, unicast addresses, or IPv4 routes.
func (WindowsNetwork) IPv6Routes() ([]Route, error) {
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_INET6)
	if err != nil {
		return nil, err
	}
	idCache := make(map[winipcfg.LUID]string, 16)
	routes := make([]Route, 0, len(rows))
	for i := range rows {
		r := &rows[i]
		id, ok := idCache[r.InterfaceLUID]
		if !ok {
			if guid, gErr := r.InterfaceLUID.GUID(); gErr == nil {
				id = guid.String()
			}
			idCache[r.InterfaceLUID] = id
		}
		if id == "" {
			continue
		}
		routes = append(routes, Route{
			InterfaceID: id,
			LUID:        uint64(r.InterfaceLUID),
			Prefix:      r.DestinationPrefix.Prefix().String(),
			NextHop:     r.NextHop.Addr().String(),
			Metric:      r.Metric,
			Protocol:    uint32(r.Protocol),
		})
	}
	sortRoutes(routes)
	return routes, nil
}

// AdapterUp checks whether a single adapter exists and is operationally up
// using one direct LUID lookup instead of a full Snapshot().
func (WindowsNetwork) AdapterUp(id string) (bool, error) {
	luid, err := ResolveLUID(id)
	if err != nil {
		return false, err
	}
	row, err := luid.Interface()
	if err != nil {
		return false, err
	}
	return row.OperStatus == winipcfg.IfOperStatusUp, nil
}

func snapshotRoutes(rows []winipcfg.MibIPforwardRow2, byLUID map[winipcfg.LUID]Adapter) []Route {
	routes := make([]Route, 0, len(rows))
	for _, r := range rows {
		a, ok := byLUID[r.InterfaceLUID]
		if !ok {
			continue
		}
		routes = append(routes, Route{InterfaceID: a.ID, InterfaceName: a.Name, LUID: uint64(r.InterfaceLUID), Prefix: r.DestinationPrefix.Prefix().String(), NextHop: r.NextHop.Addr().String(), Metric: r.Metric, Protocol: uint32(r.Protocol)})
	}
	return routes
}

func sortRoutes(routes []Route) {
	sort.Slice(routes, func(i, j int) bool {
		a, b := &routes[i], &routes[j]
		if a.InterfaceID != b.InterfaceID {
			return a.InterfaceID < b.InterfaceID
		}
		if a.Prefix != b.Prefix {
			return a.Prefix < b.Prefix
		}
		if a.NextHop != b.NextHop {
			return a.NextHop < b.NextHop
		}
		return a.Metric < b.Metric
	})
}

func ResolveLUID(id string) (winipcfg.LUID, error) {
	guid, err := windows.GUIDFromString(id)
	if err != nil {
		return 0, err
	}
	return winipcfg.LUIDFromGUID(&guid)
}

func (WindowsNetwork) SetMetric(a Adapter, metric uint32, automatic bool) error {
	var luid winipcfg.LUID
	var err error
	if a.LUID != 0 {
		luid = winipcfg.LUID(a.LUID)
	} else {
		luid, err = ResolveLUID(a.ID)
		if err != nil {
			return err
		}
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

// ErrIPv6InterfaceNotFound 表示网卡已不存在，或网卡上没有 IPv6 接口
// （例如解绑了 IPv6 协议）。调用方据此区分“无从设置”和真正的写入失败。
var ErrIPv6InterfaceNotFound = errors.New("网卡不存在或未启用 IPv6")

func ipv6InterfaceRow(id string) (*winipcfg.MibIPInterfaceRow, error) {
	guid, err := windows.GUIDFromString(id)
	if err != nil {
		return nil, fmt.Errorf("%w：%v", ErrIPv6InterfaceNotFound, err)
	}
	luid, err := winipcfg.LUIDFromGUID(&guid)
	if err != nil {
		return nil, fmt.Errorf("%w：%v", ErrIPv6InterfaceNotFound, err)
	}
	row, err := luid.IPInterface(windows.AF_INET6)
	// 网卡解绑 IPv6 协议时 Windows 可能返回“找不到”，部分驱动返回“不支持”
	// 或“参数无效”。这些都属于“没有可设置的 IPv6 接口”，不能当作写入失败，
	// 否则这类网卡会让每次应用都回滚。
	if errors.Is(err, windows.ERROR_NOT_FOUND) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND) ||
		errors.Is(err, windows.ERROR_NOT_SUPPORTED) || errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		return nil, fmt.Errorf("%w：%v", ErrIPv6InterfaceNotFound, err)
	}
	return row, err
}

// IPv6 路由发现行为（RFC 2461 / NL_ROUTER_DISCOVERY_BEHAVIOR）。
const (
	IPv6RouterDiscoveryDisabled = 0
	IPv6RouterDiscoveryEnabled  = 1
	IPv6RouterDiscoveryDHCP     = 2
)

// IPv6RouterDiscovery 读取网卡的 IPv6 路由发现设置。
func (WindowsNetwork) IPv6RouterDiscovery(id string) (int, error) {
	row, err := ipv6InterfaceRow(id)
	if err != nil {
		return 0, err
	}
	return int(row.RouterDiscoveryBehavior), nil
}

// SetIPv6RouterDiscovery 设置网卡的 IPv6 路由发现行为。设为 Disabled 后网卡
// 不再处理路由器通告，系统也不会再安装收到的 IPv6 默认路由。这是 IgnoreDefaultRoutes
// 之上的必要措施：实测该开关在某些 Windows/驱动组合下仍会被通告覆盖。
func (WindowsNetwork) SetIPv6RouterDiscovery(id string, behavior int) error {
	row, err := ipv6InterfaceRow(id)
	if err != nil {
		return err
	}
	desired := winipcfg.RouterDiscoveryBehavior(behavior)
	if row.RouterDiscoveryBehavior == desired {
		return nil
	}
	row.RouterDiscoveryBehavior = desired
	return row.Set()
}

// IPv6IgnoreDefaultRoutes 读取网卡 IPv6 接口的 DisableDefaultRoutes，
// 即 Get-NetIPInterface 显示的 IgnoreDefaultRoutes。
func (WindowsNetwork) IPv6IgnoreDefaultRoutes(id string) (bool, error) {
	row, err := ipv6InterfaceRow(id)
	if err != nil {
		return false, err
	}
	return row.DisableDefaultRoutes, nil
}

// SetIPv6IgnoreDefaultRoutes 设置为 true 后，路由器通告（RA）不再在该网卡
// 安装 IPv6 默认路由；已存在的默认路由仍需调用方另行删除。
func (WindowsNetwork) SetIPv6IgnoreDefaultRoutes(id string, ignore bool) error {
	row, err := ipv6InterfaceRow(id)
	if err != nil {
		return err
	}
	if row.DisableDefaultRoutes == ignore {
		return nil
	}
	row.DisableDefaultRoutes = ignore
	// SetIpInterfaceEntry 要求 IPv4 的 SitePrefixLength 为 0；IPv6 合法范围是
	// 0-128，winipcfg 读取时已把越界值收敛到 128，因此这里保留读取值即可。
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
