package network

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
)

// ErrIPv6InterfaceNotFound 表示网卡已不存在，或网卡上没有 IPv6 接口
// （例如解绑了 IPv6 协议）。调用方据此区分“无从设置”和真正的写入失败。
var ErrIPv6InterfaceNotFound = errors.New("网卡不存在或未启用 IPv6")

// IPv6 路由发现行为（RFC 2461 / NL_ROUTER_DISCOVERY_BEHAVIOR）。
const (
	IPv6RouterDiscoveryDisabled = 0
	IPv6RouterDiscoveryEnabled  = 1
	IPv6RouterDiscoveryDHCP     = 2
)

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

type Adapter struct {
	ID          string
	Name        string
	Description string
	Index       uint32
	LUID        uint64
	Up          bool
	Kind        string
	IfType      uint32
	Tunnel      bool
	Loopback    bool
	Addresses   []string
	DNS         []string
	Metric      uint32
	Automatic   bool
	MTU         uint32
}

type Route struct {
	InterfaceID   string
	InterfaceName string
	LUID          uint64
	Prefix        string
	NextHop       string
	Metric        uint32
	Protocol      uint32
}

func (r Route) Key() string { return fmt.Sprintf("%s|%s|%s", r.InterfaceID, r.Prefix, r.NextHop) }

type Snapshot struct {
	Adapters   []Adapter
	Routes     []Route
	IPv6Routes []Route
	Elevated   bool
}

func (s Snapshot) Adapter(id string) (Adapter, error) {
	for _, a := range s.Adapters {
		if a.ID == id {
			return a, nil
		}
	}
	return Adapter{}, errors.New("所选网卡已不存在，请刷新")
}

type Network interface {
	Snapshot() (Snapshot, error)
	SetMetric(Adapter, uint32, bool) error
	AddRoute(Route) error
	DeleteRoute(Route) error
}

type PriorityPlan struct {
	Wired          Adapter
	Wifi           Adapter
	Desired        uint32
	WiredCost      uint32
	WifiCost       uint32
	Fingerprint    string
	AlreadyApplied bool
}

func defaultCost(s Snapshot, id string) (uint32, error) {
	var best uint32 = ^uint32(0)
	for _, r := range s.Routes {
		if r.InterfaceID == id && r.Prefix == "0.0.0.0/0" && r.Metric < best {
			best = r.Metric
		}
	}
	if best == ^uint32(0) {
		return 0, errors.New("所选网卡缺少 IPv4 默认网关")
	}
	return best, nil
}

// ErrPriorityLineUnavailable reports a selected line that is not connected. A
// startup apply treats it as transient: the line may still be coming up.
var ErrPriorityLineUnavailable = errors.New("请先连接主线路和备用线路，再生成变更预览")

func MakePriorityPlan(s Snapshot, wiredID, wifiID string) (PriorityPlan, error) {
	wired, err := s.Adapter(wiredID)
	if err != nil {
		return PriorityPlan{}, err
	}
	wifi, err := s.Adapter(wifiID)
	if err != nil {
		return PriorityPlan{}, err
	}
	if wired.ID == wifi.ID {
		return PriorityPlan{}, errors.New("主线路和备用线路不能选同一网卡")
	}
	if wired.Kind == "Virtual" || IsTunnel(wired) || wifi.Kind == "Virtual" || IsTunnel(wifi) {
		return PriorityPlan{}, errors.New("请选择非虚拟、非隧道物理网卡")
	}
	if !wired.Up || !wifi.Up {
		return PriorityPlan{}, ErrPriorityLineUnavailable
	}
	wc, err := defaultCost(s, wired.ID)
	if err != nil {
		return PriorityPlan{}, err
	}
	fc, err := defaultCost(s, wifi.ID)
	if err != nil {
		return PriorityPlan{}, err
	}
	desired := int64(fc) + int64(wifi.Metric) - int64(wc) - 1
	if desired > 5 {
		desired = 5
	}
	if desired < 1 {
		return PriorityPlan{}, errors.New("默认路由成本冲突，单独调整有线跃点数无法建立优先级")
	}
	for _, wa := range wifi.Addresses {
		wp, e := netip.ParsePrefix(wa)
		if e != nil || !wp.Addr().Is4() || wp.Addr().IsLinkLocalUnicast() {
			continue
		}
		for _, r := range s.Routes {
			rp, e := netip.ParsePrefix(r.Prefix)
			if e != nil || !rp.Addr().Is4() || rp.Bits() == 0 || rp.Addr().IsMulticast() || !rp.Addr().IsPrivate() || r.InterfaceID == wifi.ID {
				continue
			}
			if rp.Bits() >= wp.Bits() && (wp.Contains(rp.Addr()) || rp.Contains(wp.Addr())) {
				return PriorityPlan{}, fmt.Errorf("热点地址 %s 与 %s 上的 %s 重叠", wa, r.InterfaceName, r.Prefix)
			}
		}
	}
	// Only stable state enters the fingerprint; elapsed route ages are excluded.
	protected := s.Routes
	raw, _ := json.Marshal(struct {
		Wired, Wifi Adapter
		Routes      []Route
	}{wired, wifi, protected})
	hash := sha256.Sum256(raw)
	return PriorityPlan{
		Wired: wired, Wifi: wifi, Desired: uint32(desired),
		WiredCost: wc, WifiCost: fc, Fingerprint: hex.EncodeToString(hash[:]),
		AlreadyApplied: !wired.Automatic && wired.Metric == uint32(desired),
	}, nil
}

// Windows interface types reported in IP_ADAPTER_ADDRESSES.IfType. Tunnels
// appear as IF_TYPE_PROP_VIRTUAL (53) on some stacks and as the standard
// IF_TYPE_TUNNEL (131) on current Windows, so both must be recognized.
const (
	ifTypeUnknown     = 0
	ifTypeTunnel      = 131
	ifTypePropVirtual = 53
	ifTypeLoopback    = 24
	ifTypeEthernet    = 6
	ifTypeWiFi        = 71
)

// IsTunnel uses interface metadata only; display names never define roles.
func IsTunnel(a Adapter) bool { return a.Tunnel || isTunnelIfType(a.IfType) }

func isTunnelIfType(ifType uint32) bool {
	return ifType == ifTypePropVirtual || ifType == ifTypeTunnel
}

// classifyAdapter maps the reported interface type to the product's kind.
// Interface type alone decides tunnels and loopback; the hardware flag keeps
// software miniports that report a physical type (hypervisor switches, Wi-Fi
// Direct stubs) out of the physical kinds.
func classifyAdapter(ifType uint32, hardware bool) (kind string, tunnel, loopback bool) {
	switch ifType {
	case ifTypePropVirtual, ifTypeTunnel:
		return "Virtual", true, false
	case ifTypeLoopback:
		return "Virtual", false, true
	case ifTypeEthernet:
		if hardware {
			return "Ethernet", false, false
		}
	case ifTypeWiFi:
		if hardware {
			return "Wi-Fi", false, false
		}
	}
	return "Virtual", false, false
}

func ValidateRoute(s Snapshot, r Route) error {
	a, err := s.Adapter(r.InterfaceID)
	if err != nil {
		return err
	}
	if !a.Up {
		return errors.New("所选网卡尚未连接")
	}
	if a.Kind == "Virtual" || IsTunnel(a) {
		return errors.New("此版本保护 VPN 和代理虚拟网卡，不在它们上增删路由")
	}
	prefix, err := netip.ParsePrefix(r.Prefix)
	if err != nil || !prefix.Addr().Is4() || prefix.Bits() == 0 || prefix != prefix.Masked() || prefix.Addr().IsMulticast() {
		return errors.New("请输入规范的 IPv4 网段；不支持修改默认路由")
	}
	hop, err := netip.ParseAddr(r.NextHop)
	if err != nil || !hop.Is4() || hop.IsMulticast() {
		return errors.New("请输入有效 IPv4 下一跳")
	}
	if r.Metric > 9999 {
		return errors.New("路由跃点数须为 0–9999")
	}
	for _, old := range s.Routes {
		owner, x := s.Adapter(old.InterfaceID)
		if x != nil || owner.Kind != "Virtual" {
			continue
		}
		existing, x := netip.ParsePrefix(old.Prefix)
		if x != nil || existing.Bits() == 0 || !existing.Addr().IsPrivate() {
			continue
		}
		if prefix.Overlaps(existing) {
			return fmt.Errorf("目标网段与 %s 的 %s 重叠，请保留 VPN 现有路由", owner.Name, old.Prefix)
		}
	}
	if hop.IsUnspecified() {
		return nil
	}
	for _, address := range a.Addresses {
		if p, e := netip.ParsePrefix(address); e == nil && p.Contains(hop) {
			return nil
		}
	}
	return errors.New("下一跳不在所选网卡的直连网段内")
}
