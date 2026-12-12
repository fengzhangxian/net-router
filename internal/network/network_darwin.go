//go:build darwin

package network

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"
)

type DarwinNetwork struct{}

// DefaultNetwork returns the native macOS Network implementation.
func DefaultNetwork() Network { return DarwinNetwork{} }

func runDarwinCmd(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (DarwinNetwork) Snapshot() (Snapshot, error) {
	s := Snapshot{Elevated: os.Geteuid() == 0}

	ifaces, err := net.Interfaces()
	if err != nil {
		return s, err
	}

	hwRaw, _ := runDarwinCmd(3*time.Second, "/usr/sbin/networksetup", "-listallhardwareports")
	hwPorts := parseDarwinHardwarePorts(hwRaw)

	orderRaw, _ := runDarwinCmd(3*time.Second, "/usr/sbin/networksetup", "-listnetworkserviceorder")
	services := parseDarwinServiceOrder(orderRaw)
	serviceByDevice := make(map[string]darwinNetworkService, len(services))
	for _, svc := range services {
		if svc.Device != "" && !svc.Disabled {
			if _, exists := serviceByDevice[svc.Device]; !exists {
				serviceByDevice[svc.Device] = svc
			}
		}
	}

	dnsRaw, _ := runDarwinCmd(3*time.Second, "/usr/sbin/scutil", "--dns")
	dnsByDevice, defaultDNS := parseDarwinScutilDNS(dnsRaw)

	byDevice := make(map[string]Adapter, len(ifaces))
	s.Adapters = make([]Adapter, 0, len(ifaces))
	for _, iface := range ifaces {
		hw := hwPorts[iface.Name]
		svc, hasSvc := serviceByDevice[iface.Name]

		portLabel := hw.Port
		if portLabel == "" {
			portLabel = svc.Port
		}
		isLoopback := iface.Flags&net.FlagLoopback != 0
		isP2P := iface.Flags&net.FlagPointToPoint != 0
		kind, ifType, tunnel, loopback := classifyDarwinAdapter(iface.Name, portLabel, isLoopback, isP2P)

		displayName := iface.Name
		if hasSvc && svc.Name != "" {
			displayName = svc.Name
		} else if hw.Port != "" {
			displayName = hw.Port
		}
		desc := portLabel
		if desc == "" {
			desc = iface.Name
		} else if desc != iface.Name {
			desc = fmt.Sprintf("%s (%s)", desc, iface.Name)
		}

		// Map macOS network service order to an intuitive metric scale so
		// MakePriorityPlan and topology ranking preserve service precedence.
		metric := uint32(100)
		if hasSvc && svc.Order > 0 {
			metric = uint32(svc.Order * 10)
		} else if tunnel {
			metric = 15
		}

		var addresses []string
		hasUsableIPv4 := false
		if addrs, addrErr := iface.Addrs(); addrErr == nil {
			for _, a := range addrs {
				ipNet, ok := a.(*net.IPNet)
				if !ok || ipNet.IP == nil {
					continue
				}
				addr, ok := netip.AddrFromSlice(ipNet.IP)
				if !ok {
					continue
				}
				addr = addr.Unmap()
				ones, _ := ipNet.Mask.Size()
				prefix := netip.PrefixFrom(addr, ones).String()
				addresses = append(addresses, prefix)
				if addr.Is4() && !addr.IsLinkLocalUnicast() && !addr.IsLoopback() {
					hasUsableIPv4 = true
				}
			}
			sort.Strings(addresses)
		}

		up := iface.Flags&net.FlagUp != 0 && (hasUsableIPv4 || loopback || (tunnel && len(addresses) > 0))
		dns := append([]string(nil), dnsByDevice[iface.Name]...)
		if len(dns) == 0 && up && kind != "Virtual" && len(defaultDNS) > 0 {
			dns = append([]string(nil), defaultDNS...)
		}

		adapter := Adapter{
			ID:          iface.Name,
			Name:        displayName,
			Description: desc,
			Index:       uint32(iface.Index),
			LUID:        uint64(iface.Index),
			Up:          up,
			Kind:        kind,
			IfType:      ifType,
			Tunnel:      tunnel,
			Loopback:    loopback,
			Addresses:   addresses,
			DNS:         dns,
			Metric:      metric,
			Automatic:   true,
			MTU:         uint32(iface.MTU),
		}
		s.Adapters = append(s.Adapters, adapter)
		byDevice[iface.Name] = adapter
	}

	if v4Raw, v4Err := runDarwinCmd(3*time.Second, "/usr/sbin/netstat", "-rn", "-f", "inet"); v4Err == nil {
		s.Routes = parseDarwinNetstatRoutes(v4Raw, false, byDevice)
	}
	if v6Raw, v6Err := runDarwinCmd(3*time.Second, "/usr/sbin/netstat", "-rn", "-f", "inet6"); v6Err == nil {
		s.IPv6Routes = parseDarwinNetstatRoutes(v6Raw, true, byDevice)
	}

	sort.Slice(s.Adapters, func(i, j int) bool {
		if (s.Adapters[i].Kind == "Virtual") != (s.Adapters[j].Kind == "Virtual") {
			return s.Adapters[i].Kind != "Virtual"
		}
		if s.Adapters[i].Metric != s.Adapters[j].Metric {
			return s.Adapters[i].Metric < s.Adapters[j].Metric
		}
		return s.Adapters[i].Index < s.Adapters[j].Index
	})
	return s, nil
}

func (DarwinNetwork) IPv6Routes() ([]Route, error) {
	s, err := (DarwinNetwork{}).Snapshot()
	if err != nil {
		return nil, err
	}
	return s.IPv6Routes, nil
}

func (DarwinNetwork) AdapterUp(id string) (bool, error) {
	iface, err := net.InterfaceByName(id)
	if err != nil {
		return false, err
	}
	if iface.Flags&net.FlagUp == 0 {
		return false, nil
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return false, err
	}
	for _, a := range addrs {
		if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil {
			if addr, ok := netip.AddrFromSlice(ipNet.IP); ok {
				addr = addr.Unmap()
				if addr.Is4() && !addr.IsLinkLocalUnicast() && !addr.IsLoopback() {
					return true, nil
				}
			}
		}
	}
	return false, nil
}

// SetMetric adjusts macOS network service priority order so the chosen primary
// interface owns the default route when metric is set low (!automatic).
func (DarwinNetwork) SetMetric(a Adapter, metric uint32, automatic bool) error {
	if os.Geteuid() != 0 {
		return errors.New("修改 macOS 网卡优先级需要管理员权限")
	}
	if automatic {
		return nil
	}
	orderRaw, err := runDarwinCmd(3*time.Second, "/usr/sbin/networksetup", "-listnetworkserviceorder")
	if err != nil {
		return fmt.Errorf("读取 macOS 网络服务顺序失败：%w", err)
	}
	services := parseDarwinServiceOrder(orderRaw)
	var targetName string
	var others []string
	for _, svc := range services {
		if svc.Disabled || svc.Name == "" {
			continue
		}
		if svc.Device == a.ID || strings.EqualFold(svc.Name, a.Name) {
			if targetName == "" {
				targetName = svc.Name
				continue
			}
		}
		others = append(others, svc.Name)
	}
	if targetName == "" {
		return nil
	}
	args := make([]string, 0, len(others)+2)
	args = append(args, "-ordernetworkservices", targetName)
	args = append(args, others...)
	if out, err := runDarwinCmd(5*time.Second, "/usr/sbin/networksetup", args...); err != nil {
		return fmt.Errorf("调整 macOS 网络服务顺序失败：%s (%w)", strings.TrimSpace(out), err)
	}
	return nil
}

func darwinRouteArgs(action string, r Route) ([]string, error) {
	prefix, err := netip.ParsePrefix(r.Prefix)
	if err != nil {
		return nil, err
	}
	hop, err := netip.ParseAddr(r.NextHop)
	if err != nil {
		return nil, err
	}
	args := []string{"-n", action}
	if prefix.Addr().Is6() {
		args = append(args, "-inet6")
	}
	if prefix.Bits() == 0 {
		args = append(args, "default")
	} else {
		args = append(args, "-net", prefix.Masked().String())
	}
	if hop.IsUnspecified() {
		if strings.TrimSpace(r.InterfaceID) == "" {
			return nil, errors.New("直连路由缺少网卡名称")
		}
		args = append(args, "-interface", r.InterfaceID)
	} else {
		args = append(args, hop.Unmap().String())
	}
	return args, nil
}

func (DarwinNetwork) AddRoute(r Route) error {
	if os.Geteuid() != 0 {
		return errors.New("添加 macOS 系统路由需要管理员权限")
	}
	args, err := darwinRouteArgs("add", r)
	if err != nil {
		return err
	}
	out, err := runDarwinCmd(5*time.Second, "/sbin/route", args...)
	if err != nil && !strings.Contains(strings.ToLower(out), "file exists") {
		return fmt.Errorf("添加路由 %s 失败：%s (%w)", r.Prefix, strings.TrimSpace(out), err)
	}
	return nil
}

func (DarwinNetwork) DeleteRoute(r Route) error {
	if os.Geteuid() != 0 {
		return errors.New("删除 macOS 系统路由需要管理员权限")
	}
	args, err := darwinRouteArgs("delete", r)
	if err != nil {
		return err
	}
	out, err := runDarwinCmd(5*time.Second, "/sbin/route", args...)
	if err != nil && !strings.Contains(strings.ToLower(out), "not in table") {
		return fmt.Errorf("删除路由 %s 失败：%s (%w)", r.Prefix, strings.TrimSpace(out), err)
	}
	return nil
}

func darwinServiceNameForDevice(device string) (string, error) {
	orderRaw, err := runDarwinCmd(3*time.Second, "/usr/sbin/networksetup", "-listnetworkserviceorder")
	if err != nil {
		return "", err
	}
	for _, svc := range parseDarwinServiceOrder(orderRaw) {
		if !svc.Disabled && svc.Device == device && svc.Name != "" {
			return svc.Name, nil
		}
	}
	return "", fmt.Errorf("%w：%s", ErrIPv6InterfaceNotFound, device)
}

func (DarwinNetwork) IPv6IgnoreDefaultRoutes(id string) (bool, error) {
	svcName, err := darwinServiceNameForDevice(id)
	if err != nil {
		return false, err
	}
	out, err := runDarwinCmd(3*time.Second, "/usr/sbin/networksetup", "-getinfo", svcName)
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "IPv6:") {
			return strings.EqualFold(strings.TrimSpace(strings.TrimPrefix(trimmed, "IPv6:")), "Off"), nil
		}
	}
	return false, nil
}

func (DarwinNetwork) SetIPv6IgnoreDefaultRoutes(id string, ignore bool) error {
	if os.Geteuid() != 0 {
		return errors.New("修改 macOS IPv6 设置需要管理员权限")
	}
	svcName, err := darwinServiceNameForDevice(id)
	if err != nil {
		return err
	}
	flag := "-setv6automatic"
	if ignore {
		flag = "-setv6off"
	}
	if out, err := runDarwinCmd(5*time.Second, "/usr/sbin/networksetup", flag, svcName); err != nil {
		return fmt.Errorf("设置 %s IPv6 状态失败：%s (%w)", svcName, strings.TrimSpace(out), err)
	}
	return nil
}
