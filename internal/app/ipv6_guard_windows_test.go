package app

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"net-router/internal/network"
)

// fakeIPv6Routes 模拟路由表和网卡 IPv6 设置。maps 中没有的网卡视为不存在；
// setErr/rdSetErr 中的网卡写入失败；advertise 模拟路由器通告。
type fakeIPv6Routes struct {
	routes  []network.Route
	flags   map[string]bool
	rd      map[string]int
	setErr  map[string]error
	rdSetEr map[string]error
	sets    int
}

func (f *fakeIPv6Routes) readFlag(id string) (bool, error) {
	value, ok := f.flags[id]
	if !ok {
		return false, network.ErrIPv6InterfaceNotFound
	}
	return value, nil
}

func (f *fakeIPv6Routes) setFlag(id string, value bool) error {
	if err := f.setErr[id]; err != nil {
		return err
	}
	if _, ok := f.flags[id]; !ok {
		return network.ErrIPv6InterfaceNotFound
	}
	f.sets++
	f.flags[id] = value
	return nil
}

func (f *fakeIPv6Routes) readRD(id string) (int, error) {
	value, ok := f.rd[id]
	if !ok {
		return 0, network.ErrIPv6InterfaceNotFound
	}
	return value, nil
}

func (f *fakeIPv6Routes) setRD(id string, value int) error {
	if err := f.rdSetEr[id]; err != nil {
		return err
	}
	if _, ok := f.rd[id]; !ok {
		return network.ErrIPv6InterfaceNotFound
	}
	f.rd[id] = value
	return nil
}

// advertise 模拟路由器通告：路由发现关闭的网卡不处理通告。这里故意不看
// IgnoreDefaultRoutes，复现实测中该开关开启后系统仍安装默认路由的情况。
func (f *fakeIPv6Routes) advertise(route network.Route) bool {
	if _, ok := f.flags[route.InterfaceID]; !ok {
		return false
	}
	if f.rd[route.InterfaceID] == network.IPv6RouterDiscoveryDisabled {
		return false
	}
	if f.has(route.InterfaceID, route.Prefix, route.NextHop) {
		return false
	}
	f.routes = append(f.routes, route)
	return true
}

func (f *fakeIPv6Routes) list() ([]network.Route, error) {
	return append([]network.Route(nil), f.routes...), nil
}

func (f *fakeIPv6Routes) add(route network.Route) error {
	f.routes = append(f.routes, route)
	return nil
}

func (f *fakeIPv6Routes) delete(route network.Route) error {
	kept := make([]network.Route, 0, len(f.routes))
	for _, current := range f.routes {
		if current.Key() != route.Key() {
			kept = append(kept, current)
		}
	}
	f.routes = kept
	return nil
}

func (f *fakeIPv6Routes) ops() ipv6EgressGuardOps {
	return ipv6EgressGuardOps{List: f.list, Add: f.add, Delete: f.delete,
		ReadIgnoreDefaultRoutes: f.readFlag, SetIgnoreDefaultRoutes: f.setFlag,
		ReadRouterDiscovery: f.readRD, SetRouterDiscovery: f.setRD}
}

func (f *fakeIPv6Routes) has(interfaceID, prefix, nextHop string) bool {
	key := (network.Route{InterfaceID: interfaceID, Prefix: prefix, NextHop: nextHop}).Key()
	for _, route := range f.routes {
		if route.Key() == key {
			return true
		}
	}
	return false
}

func ipv6GuardFixture() *fakeIPv6Routes {
	return &fakeIPv6Routes{routes: []network.Route{
		{InterfaceID: "wired", Prefix: "::/0", NextHop: "fe80::1", Metric: 256},
		{InterfaceID: "wifi", Prefix: "::/0", NextHop: "fe80::2", Metric: 256},
		{InterfaceID: "vpn", Prefix: "::/0", NextHop: "fe80::3", Metric: 50},
		{InterfaceID: "wifi", Prefix: "2001:db8::/64", NextHop: "::", Metric: 256},
		{InterfaceID: "wired", Prefix: "0.0.0.0/0", NextHop: "192.168.30.1", Metric: 0},
	}, flags: map[string]bool{"wired": false, "wifi": false, "vpn": false}, rd: map[string]int{"wired": network.IPv6RouterDiscoveryEnabled, "wifi": network.IPv6RouterDiscoveryEnabled, "vpn": network.IPv6RouterDiscoveryEnabled}, setErr: map[string]error{}, rdSetEr: map[string]error{}}
}

func readIPv6GuardState(t *testing.T, root string) (ipv6EgressGuardState, bool) {
	t.Helper()
	state, exists, err := loadIPv6EgressGuardState(filepath.Join(root, ipv6EgressGuardFileName))
	if err != nil {
		t.Fatal(err)
	}
	return state, exists
}

func TestIPv6EgressGuardRemovesAndRestoresSelectedDefaults(t *testing.T) {
	root := t.TempDir()
	fake := ipv6GuardFixture()

	if err := reconcileIPv6EgressGuard(root, true, []string{"wired", "wifi"}, fake.ops()); err != nil {
		t.Fatal(err)
	}
	if fake.has("wired", "::/0", "fe80::1") || fake.has("wifi", "::/0", "fe80::2") {
		t.Fatal("selected IPv6 default routes were not removed")
	}
	if !fake.has("vpn", "::/0", "fe80::3") {
		t.Fatal("unselected adapter default route was removed")
	}
	if !fake.has("wifi", "2001:db8::/64", "::") || !fake.has("wired", "0.0.0.0/0", "192.168.30.1") {
		t.Fatal("non-default or IPv4 route was removed")
	}
	state, exists := readIPv6GuardState(t, root)
	if !exists || state.Version != ipv6EgressGuardStateVersion || len(state.AdapterIDs) != 2 || len(state.Routes) != 2 || len(state.Flags) != 2 {
		t.Fatalf("guard state = %+v", state)
	}

	if err := reconcileIPv6EgressGuard(root, true, []string{"wifi", "wired"}, fake.ops()); err != nil {
		t.Fatal(err)
	}
	again, _ := readIPv6GuardState(t, root)
	if len(again.Routes) != 2 {
		t.Fatalf("repeated apply duplicated guard state: %+v", again)
	}

	if err := reconcileIPv6EgressGuard(root, false, nil, fake.ops()); err != nil {
		t.Fatal(err)
	}
	if !fake.has("wired", "::/0", "fe80::1") || !fake.has("wifi", "::/0", "fe80::2") {
		t.Fatal("IPv6 default routes were not restored")
	}
	if _, err := os.Stat(filepath.Join(root, ipv6EgressGuardFileName)); !os.IsNotExist(err) {
		t.Fatal("guard state file was not removed")
	}
}

func TestIPv6EgressGuardRemovesReappearedRoutesWithoutChangingBackup(t *testing.T) {
	root := t.TempDir()
	fake := ipv6GuardFixture()
	if err := reconcileIPv6EgressGuard(root, true, []string{"wired", "wifi"}, fake.ops()); err != nil {
		t.Fatal(err)
	}
	fake.routes = append(fake.routes, network.Route{InterfaceID: "wifi", Prefix: "::/0", NextHop: "fe80::9", Metric: 128})

	if err := reconcileIPv6EgressGuard(root, true, []string{"wired", "wifi"}, fake.ops()); err != nil {
		t.Fatal(err)
	}
	if fake.has("wifi", "::/0", "fe80::9") {
		t.Fatal("reappeared IPv6 default route was not removed")
	}
	state, _ := readIPv6GuardState(t, root)
	if len(state.Routes) != 2 {
		t.Fatalf("reappeared route replaced the original backup: %+v", state)
	}

	if err := reconcileIPv6EgressGuard(root, false, nil, fake.ops()); err != nil {
		t.Fatal(err)
	}
	if !fake.has("wifi", "::/0", "fe80::2") || fake.has("wifi", "::/0", "fe80::9") {
		t.Fatal("backup did not restore the original wireless gateway")
	}
}

func TestIPv6EgressGuardRestoresWhenAdapterSelectionChanges(t *testing.T) {
	root := t.TempDir()
	fake := ipv6GuardFixture()
	if err := reconcileIPv6EgressGuard(root, true, []string{"wired", "wifi"}, fake.ops()); err != nil {
		t.Fatal(err)
	}

	if err := reconcileIPv6EgressGuard(root, true, []string{"wired", "vpn"}, fake.ops()); err != nil {
		t.Fatal(err)
	}
	if !fake.has("wifi", "::/0", "fe80::2") {
		t.Fatal("old wireless default route was not restored")
	}
	if fake.has("wired", "::/0", "fe80::1") || fake.has("vpn", "::/0", "fe80::3") {
		t.Fatal("new adapter selection was not guarded")
	}
	state, _ := readIPv6GuardState(t, root)
	if len(state.AdapterIDs) != 2 || state.AdapterIDs[0] != "vpn" || state.AdapterIDs[1] != "wired" {
		t.Fatalf("guard state adapters = %+v", state.AdapterIDs)
	}

	if err := reconcileIPv6EgressGuard(root, false, nil, fake.ops()); err != nil {
		t.Fatal(err)
	}
	if !fake.has("wired", "::/0", "fe80::1") || !fake.has("vpn", "::/0", "fe80::3") {
		t.Fatal("new selection routes were not restored")
	}
}

func TestIPv6EgressGuardRejectsCorruptState(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, ipv6EgressGuardFileName)
	if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reconcileIPv6EgressGuard(root, false, nil, ipv6GuardFixture().ops()); err != nil {
		t.Fatalf("quarantined state blocked reconciliation: %v", err)
	}
	matches, _ := filepath.Glob(path + ".corrupt-*")
	if len(matches) != 1 {
		t.Fatal("corrupt guard state was not quarantined")
	}
	if err := os.WriteFile(path, []byte(`{"Version":1,"AdapterIDs":["wifi"],"Routes":[{"InterfaceID":"wifi","Prefix":"2001:db8::/64"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reconcileIPv6EgressGuard(root, false, nil, ipv6GuardFixture().ops()); err == nil {
		t.Fatal("non-default guard route was accepted")
	}
}

func TestIPv6EgressGuardRequiresSelectedAdapters(t *testing.T) {
	fake := ipv6GuardFixture()
	err := reconcileIPv6EgressGuard(t.TempDir(), true, nil, fake.ops())
	if err == nil {
		t.Fatal("guard accepted an empty adapter selection")
	}
	if !fake.has("wired", "::/0", "fe80::1") || !fake.has("wifi", "::/0", "fe80::2") {
		t.Fatal("guard changed routes without a selected adapter pair")
	}
}

func TestIPv6GuardRequiredFollowsEffectivePolicy(t *testing.T) {
	scheme := DesktopScheme{WiredID: "wired", WifiID: "wifi", SubscriptionURL: "https://sub.example/config"}
	settings := AppSettings{BlockIPv6Egress: true}
	cases := []struct {
		mode, persisted string
		want            bool
	}{
		{mode: "split", persisted: "split", want: true},
		{mode: "wifi", persisted: "split", want: true},
		{mode: "wifi", persisted: "wired", want: false},
		{mode: "wired", persisted: "wired", want: false},
	}
	for _, tc := range cases {
		if got := ipv6GuardRequired(settings, tc.mode, tc.persisted, scheme); got != tc.want {
			t.Fatalf("mode=%s persisted=%s required=%t want %t", tc.mode, tc.persisted, got, tc.want)
		}
	}
	if ipv6GuardRequired(AppSettings{}, "split", "split", scheme) {
		t.Fatal("disabled setting still required the guard")
	}
}

func TestIPv6EgressGuardLeavesRoutesWhenDisabledWithoutState(t *testing.T) {
	root := t.TempDir()
	fake := ipv6GuardFixture()
	if err := reconcileIPv6EgressGuard(root, false, []string{"wired", "wifi"}, fake.ops()); err != nil {
		t.Fatal(err)
	}
	if len(fake.routes) != 5 {
		t.Fatalf("disabled guard changed routes: %+v", fake.routes)
	}
	if _, err := os.Stat(filepath.Join(root, ipv6EgressGuardFileName)); !os.IsNotExist(err) {
		t.Fatal("disabled guard created a state file")
	}
}

// 复现本机缺陷：只删路由时，RA 在巡检间隙重新安装默认路由。启用保护后
// 标志为 true，RA 不再生效；关闭保护后恢复原标志和路由。
func TestIPv6EgressGuardBlocksRouterAdvertisementReinstall(t *testing.T) {
	root := t.TempDir()
	fake := ipv6GuardFixture()
	if err := reconcileIPv6EgressGuard(root, true, []string{"wired", "wifi"}, fake.ops()); err != nil {
		t.Fatal(err)
	}
	if !fake.flags["wifi"] || !fake.flags["wired"] {
		t.Fatalf("IgnoreDefaultRoutes 未启用：%v", fake.flags)
	}
	if fake.flags["vpn"] {
		t.Fatal("未选择的网卡标志被修改")
	}
	ra := network.Route{InterfaceID: "wifi", Prefix: "::/0", NextHop: "fe80::2", Metric: 256}
	if fake.advertise(ra) {
		t.Fatal("保护期间 RA 仍能重新安装默认路由")
	}
	if err := reconcileIPv6EgressGuard(root, false, nil, fake.ops()); err != nil {
		t.Fatal(err)
	}
	if fake.flags["wifi"] || fake.flags["wired"] {
		t.Fatalf("关闭保护后标志未恢复：%v", fake.flags)
	}
	if !fake.has("wifi", "::/0", "fe80::2") || !fake.has("wired", "::/0", "fe80::1") {
		t.Fatal("关闭保护后默认路由未恢复")
	}
}

func TestIPv6EgressGuardEnablesWithoutInitialDefaultRoute(t *testing.T) {
	root := t.TempDir()
	fake := &fakeIPv6Routes{flags: map[string]bool{"wired": false, "wifi": false}, rd: map[string]int{"wired": network.IPv6RouterDiscoveryEnabled, "wifi": network.IPv6RouterDiscoveryEnabled}, setErr: map[string]error{}, rdSetEr: map[string]error{}}
	if err := reconcileIPv6EgressGuard(root, true, []string{"wired", "wifi"}, fake.ops()); err != nil {
		t.Fatal(err)
	}
	state, exists := readIPv6GuardState(t, root)
	if !exists || len(state.Flags) != 2 || len(state.Routes) != 0 {
		t.Fatalf("无默认路由时未启用保护：%+v", state)
	}
	if !fake.flags["wifi"] || fake.advertise(network.Route{InterfaceID: "wifi", Prefix: "::/0", NextHop: "fe80::2"}) {
		t.Fatal("无初始默认路由时 RA 仍能安装默认路由")
	}
	if err := reconcileIPv6EgressGuard(root, false, nil, fake.ops()); err != nil {
		t.Fatal(err)
	}
	if fake.flags["wifi"] || fake.flags["wired"] || len(fake.routes) != 0 {
		t.Fatalf("关闭后状态 flags=%v routes=%v", fake.flags, fake.routes)
	}
	if _, err := os.Stat(filepath.Join(root, ipv6EgressGuardFileName)); !os.IsNotExist(err) {
		t.Fatal("记录文件未删除")
	}
}

func TestIPv6EgressGuardKeepsOriginalTrueFlag(t *testing.T) {
	root := t.TempDir()
	fake := ipv6GuardFixture()
	fake.flags["wired"] = true
	for i := 0; i < 3; i++ {
		if err := reconcileIPv6EgressGuard(root, true, []string{"wired", "wifi"}, fake.ops()); err != nil {
			t.Fatal(err)
		}
	}
	state, _ := readIPv6GuardState(t, root)
	if flag, _ := findIPv6GuardFlag(state.Flags, "wifi"); flag.Original {
		t.Fatal("反复巡检把本程序写入的 true 覆盖成了原值")
	}
	if err := reconcileIPv6EgressGuard(root, false, nil, fake.ops()); err != nil {
		t.Fatal(err)
	}
	if !fake.flags["wired"] || fake.flags["wifi"] {
		t.Fatalf("原值未按记录恢复：%v", fake.flags)
	}
}

func TestIPv6EgressGuardPartialSetFailureRetriesAndDisables(t *testing.T) {
	root := t.TempDir()
	fake := ipv6GuardFixture()
	fake.setErr["wifi"] = errors.New("拒绝访问")
	if err := reconcileIPv6EgressGuard(root, true, []string{"wired", "wifi"}, fake.ops()); err == nil {
		t.Fatal("标志设置失败未报告")
	}
	state, exists := readIPv6GuardState(t, root)
	if !exists || len(state.Flags) != 2 {
		t.Fatalf("设置失败时原值未保留：%+v", state)
	}
	if fake.has("wifi", "::/0", "fe80::2") || !fake.flags["wired"] {
		t.Fatal("部分失败时未尽量保护其余部分")
	}
	delete(fake.setErr, "wifi")
	if err := reconcileIPv6EgressGuard(root, true, []string{"wired", "wifi"}, fake.ops()); err != nil {
		t.Fatal(err)
	}
	if !fake.flags["wifi"] {
		t.Fatal("重试未启用标志")
	}
	// 关闭时恢复失败：记录必须保留，再次关闭可完成恢复。
	fake.setErr["wired"] = errors.New("拒绝访问")
	if err := reconcileIPv6EgressGuard(root, false, nil, fake.ops()); err == nil {
		t.Fatal("恢复失败未报告")
	}
	if state, exists = readIPv6GuardState(t, root); !exists || len(state.Flags) != 2 || len(state.Routes) != 2 {
		t.Fatalf("恢复失败后记录丢失：%+v", state)
	}
	delete(fake.setErr, "wired")
	if err := reconcileIPv6EgressGuard(root, false, nil, fake.ops()); err != nil {
		t.Fatal(err)
	}
	if fake.flags["wired"] || fake.flags["wifi"] || !fake.has("wifi", "::/0", "fe80::2") {
		t.Fatalf("重试关闭未恢复：%v", fake.flags)
	}
	if _, err := os.Stat(filepath.Join(root, ipv6EgressGuardFileName)); !os.IsNotExist(err) {
		t.Fatal("恢复完成后记录未删除")
	}
}

func TestIPv6EgressGuardSaveFailureLeavesAdapterUntouched(t *testing.T) {
	// 以普通文件占位数据目录，使记录无法写入。
	root := filepath.Join(t.TempDir(), "blocked")
	if err := os.WriteFile(root, []byte("not a dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	fake := ipv6GuardFixture()
	if err := reconcileIPv6EgressGuard(root, true, []string{"wired", "wifi"}, fake.ops()); err == nil {
		t.Fatal("记录无法写入时未报错")
	}
	if fake.sets != 0 || !fake.has("wifi", "::/0", "fe80::2") {
		t.Fatal("原值未落盘就修改了网卡")
	}
}

func TestIPv6EgressGuardAdapterChangeAndDisappearance(t *testing.T) {
	root := t.TempDir()
	fake := ipv6GuardFixture()
	if err := reconcileIPv6EgressGuard(root, true, []string{"wired", "wifi"}, fake.ops()); err != nil {
		t.Fatal(err)
	}
	if err := reconcileIPv6EgressGuard(root, true, []string{"wired", "vpn"}, fake.ops()); err != nil {
		t.Fatal(err)
	}
	if fake.flags["wifi"] || !fake.flags["vpn"] || !fake.flags["wired"] {
		t.Fatalf("换网卡后标志 %v", fake.flags)
	}
	state, _ := readIPv6GuardState(t, root)
	if flag, _ := findIPv6GuardFlag(state.Flags, "wired"); flag.Original {
		t.Fatal("换网卡后有线网卡原值被覆盖")
	}
	// vpn 网卡拔出后关闭保护：原值进入待恢复项，网卡回来后恢复。
	delete(fake.flags, "vpn")
	if err := reconcileIPv6EgressGuard(root, false, nil, fake.ops()); err != nil {
		t.Fatal(err)
	}
	state, exists := readIPv6GuardState(t, root)
	if !exists || state.active() || len(state.Pending) != 1 || state.Pending[0].InterfaceID != "vpn" {
		t.Fatalf("消失网卡的原值未保留：%+v", state)
	}
	fake.flags["vpn"] = true
	if err := reconcileIPv6EgressGuard(root, false, nil, fake.ops()); err != nil {
		t.Fatal(err)
	}
	if fake.flags["vpn"] {
		t.Fatal("网卡重新出现后标志未恢复")
	}
	if _, err := os.Stat(filepath.Join(root, ipv6EgressGuardFileName)); !os.IsNotExist(err) {
		t.Fatal("待恢复项完成后记录未删除")
	}
}

func TestIPv6EgressGuardSkipsMissingAdapterUntilItReturns(t *testing.T) {
	root := t.TempDir()
	fake := ipv6GuardFixture()
	delete(fake.flags, "wifi")
	if err := reconcileIPv6EgressGuard(root, true, []string{"wired", "wifi"}, fake.ops()); err != nil {
		t.Fatalf("缺失网卡阻断了保护：%v", err)
	}
	state, _ := readIPv6GuardState(t, root)
	if len(state.Flags) != 1 {
		t.Fatalf("缺失网卡被记录了原值：%+v", state)
	}
	fake.flags["wifi"] = false
	if err := reconcileIPv6EgressGuard(root, true, []string{"wired", "wifi"}, fake.ops()); err != nil {
		t.Fatal(err)
	}
	if state, _ = readIPv6GuardState(t, root); len(state.Flags) != 2 || !fake.flags["wifi"] {
		t.Fatalf("网卡出现后未接管：%+v", state)
	}
}

func TestIPv6EgressGuardPendingReusedWhenReselected(t *testing.T) {
	root := t.TempDir()
	fake := ipv6GuardFixture()
	if err := reconcileIPv6EgressGuard(root, true, []string{"wifi"}, fake.ops()); err != nil {
		t.Fatal(err)
	}
	// 关闭时无线网卡暂时不在；回来时仍为本程序写入的 true，恢复又暂时失败。
	delete(fake.flags, "wifi")
	if err := reconcileIPv6EgressGuard(root, false, nil, fake.ops()); err != nil {
		t.Fatal(err)
	}
	fake.flags["wifi"] = true
	fake.setErr["wifi"] = errors.New("暂时失败")
	_ = reconcileIPv6EgressGuard(root, false, nil, fake.ops())
	delete(fake.setErr, "wifi")
	if err := reconcileIPv6EgressGuard(root, true, []string{"wifi"}, fake.ops()); err != nil {
		t.Fatal(err)
	}
	state, _ := readIPv6GuardState(t, root)
	if flag, ok := findIPv6GuardFlag(state.Flags, "wifi"); !ok || flag.Original || len(state.Pending) != 0 {
		t.Fatalf("重新选中时未沿用待恢复原值：%+v", state)
	}
}

func TestIPv6EgressGuardUpgradesLegacyRecord(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, ipv6EgressGuardFileName)
	legacy := []byte(`{"Version":1,"AdapterIDs":["wifi","wired"],"Routes":[{"InterfaceID":"wifi","Prefix":"::/0","NextHop":"fe80::2","Metric":256}]}`)
	if err := os.WriteFile(path, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	fake := &fakeIPv6Routes{flags: map[string]bool{"wired": false, "wifi": false}, rd: map[string]int{"wired": network.IPv6RouterDiscoveryEnabled, "wifi": network.IPv6RouterDiscoveryEnabled}, setErr: map[string]error{}, rdSetEr: map[string]error{}}
	// 旧版保护期间 RA 重新安装的默认路由不能补录为原始路由。
	fake.routes = []network.Route{{InterfaceID: "wifi", Prefix: "::/0", NextHop: "fe80::9", Metric: 256}}
	if err := reconcileIPv6EgressGuard(root, true, []string{"wired", "wifi"}, fake.ops()); err != nil {
		t.Fatal(err)
	}
	state, _ := readIPv6GuardState(t, root)
	if state.Version != ipv6EgressGuardStateVersion || len(state.Flags) != 2 || len(state.Routes) != 1 || state.Routes[0].NextHop != "fe80::2" {
		t.Fatalf("旧记录升级结果：%+v", state)
	}
	if !fake.flags["wifi"] || fake.has("wifi", "::/0", "fe80::9") {
		t.Fatal("旧记录升级后未启用标志或未删除重装路由")
	}
	if err := reconcileIPv6EgressGuard(root, false, nil, fake.ops()); err != nil {
		t.Fatal(err)
	}
	if fake.flags["wifi"] || !fake.has("wifi", "::/0", "fe80::2") {
		t.Fatal("升级记录关闭后未恢复")
	}
}

// 复现实测：IgnoreDefaultRoutes 开启后系统仍会按路由器通告安装默认路由，
// 必须关闭路由发现才能真正阻断；关闭保护后恢复原设置。
func TestIPv6EgressGuardDisablesRouterDiscoveryAndRestoresIt(t *testing.T) {
	root := t.TempDir()
	fake := ipv6GuardFixture()
	fake.rd["wired"] = network.IPv6RouterDiscoveryDHCP
	if err := reconcileIPv6EgressGuard(root, true, []string{"wired", "wifi"}, fake.ops()); err != nil {
		t.Fatal(err)
	}
	if fake.rd["wired"] != network.IPv6RouterDiscoveryDisabled || fake.rd["wifi"] != network.IPv6RouterDiscoveryDisabled {
		t.Fatalf("路由发现未关闭：%v", fake.rd)
	}
	if fake.rd["vpn"] != network.IPv6RouterDiscoveryEnabled {
		t.Fatal("未选择的网卡路由发现被修改")
	}
	// 即使 IgnoreDefaultRoutes 被系统重置，通告也无法再安装默认路由。
	fake.flags["wifi"] = false
	if fake.advertise(network.Route{InterfaceID: "wifi", Prefix: "::/0", NextHop: "fe80::9"}) {
		t.Fatal("关闭路由发现后仍接受了路由器通告")
	}
	if err := reconcileIPv6EgressGuard(root, false, nil, fake.ops()); err != nil {
		t.Fatal(err)
	}
	if fake.rd["wired"] != network.IPv6RouterDiscoveryDHCP || fake.rd["wifi"] != network.IPv6RouterDiscoveryEnabled {
		t.Fatalf("路由发现原值未恢复：%v", fake.rd)
	}
}

func TestIPv6EgressGuardUpgradesVersion2RouterDiscovery(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, ipv6EgressGuardFileName)
	legacy := []byte(`{"Version":2,"AdapterIDs":["wifi","wired"],"Routes":[{"InterfaceID":"wifi","Prefix":"::/0","NextHop":"fe80::2","Metric":256}],"Flags":[{"InterfaceID":"wifi","Original":false},{"InterfaceID":"wired","Original":true}]}`)
	if err := os.WriteFile(path, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	fake := &fakeIPv6Routes{flags: map[string]bool{"wired": true, "wifi": true}, rd: map[string]int{"wired": network.IPv6RouterDiscoveryDHCP, "wifi": network.IPv6RouterDiscoveryEnabled}, setErr: map[string]error{}, rdSetEr: map[string]error{}}
	if err := reconcileIPv6EgressGuard(root, true, []string{"wired", "wifi"}, fake.ops()); err != nil {
		t.Fatal(err)
	}
	state, _ := readIPv6GuardState(t, root)
	for _, id := range []string{"wired", "wifi"} {
		flag, ok := findIPv6GuardFlag(state.Flags, id)
		if !ok || flag.RouterDiscovery == nil {
			t.Fatalf("%s 的路由发现原值未补录：%+v", id, state.Flags)
		}
	}
	if flag, _ := findIPv6GuardFlag(state.Flags, "wifi"); flag.Original {
		t.Fatal("版本 2 的 IgnoreDefaultRoutes 原值被覆盖")
	}
	if err := reconcileIPv6EgressGuard(root, false, nil, fake.ops()); err != nil {
		t.Fatal(err)
	}
	if fake.rd["wired"] != network.IPv6RouterDiscoveryDHCP || fake.rd["wifi"] != network.IPv6RouterDiscoveryEnabled {
		t.Fatalf("升级记录关闭后未恢复路由发现：%v", fake.rd)
	}
	if !fake.flags["wired"] || fake.flags["wifi"] {
		t.Fatalf("升级记录关闭后未恢复 IgnoreDefaultRoutes：%v", fake.flags)
	}
}

func TestIPv6RollbackRestoresFlagsRecordedByFailedSync(t *testing.T) {
	root := t.TempDir()
	fake := ipv6GuardFixture()
	// 同步前未启用保护，本次同步启用后失败；事务回滚已删除记录文件。
	if err := reconcileIPv6EgressGuard(root, true, []string{"wired", "wifi"}, fake.ops()); err != nil {
		t.Fatal(err)
	}
	applied, _ := readIPv6GuardState(t, root)
	if err := os.Remove(filepath.Join(root, ipv6EgressGuardFileName)); err != nil {
		t.Fatal(err)
	}
	ctx := applyRollbackContext{root: root, appliedIPv6: applied}
	fake.setErr["wifi"] = errors.New("拒绝访问")
	if err := ctx.restoreIPv6With(fake.ops()); err == nil {
		t.Fatal("回滚恢复失败未报告")
	}
	if state, exists := readIPv6GuardState(t, root); !exists || len(state.Pending) != 1 || state.Pending[0].InterfaceID != "wifi" {
		t.Fatalf("回滚失败后原值丢失：%+v", state)
	}
	delete(fake.setErr, "wifi")
	if err := reconcileIPv6EgressGuard(root, false, nil, fake.ops()); err != nil {
		t.Fatal(err)
	}
	if fake.flags["wifi"] || fake.flags["wired"] {
		t.Fatalf("回滚后标志未恢复：%v", fake.flags)
	}
	if !fake.has("wifi", "::/0", "fe80::2") || !fake.has("wired", "::/0", "fe80::1") {
		t.Fatal("回滚后默认路由未恢复")
	}
}

// TestIPv6GuardStatusDistinguishesMissingLedger ensures the status view never
// claims "no IPv6 default route" just because the guard ledger is absent or
// unreadable.
func TestIPv6GuardStatusDistinguishesMissingLedger(t *testing.T) {
	root := t.TempDir()
	a := &App{engine: Engine{Store: Store{Root: root}}, blockIPv6Egress: true}
	path := filepath.Join(root, ipv6EgressGuardFileName)
	defaultRoute := network.Route{InterfaceID: "wifi", Prefix: "::/0", NextHop: "fe80::1"}

	// 台账缺失，快照仍有 IPv6 默认路由：警示未受保护。
	a.snapshot = network.Snapshot{IPv6Routes: []network.Route{defaultRoute}}
	a.refreshIPv6GuardStatus()
	if a.ipv6GuardStatus != "已启用 · 仍有 IPv6 默认路由未受保护" {
		t.Fatalf("missing ledger with default route: %q", a.ipv6GuardStatus)
	}
	if got := a.ipv6GuardDetail(); got != "保护未应用：仍有 IPv6 默认路由未受保护，请重新应用配置" {
		t.Fatalf("missing ledger detail: %q", got)
	}

	// 台账缺失，快照没有默认路由：只显示状态未知，不断言没有默认路由。
	a.snapshot = network.Snapshot{IPv6Routes: []network.Route{{InterfaceID: "wifi", Prefix: "2001:db8::/64", NextHop: "::"}}}
	a.refreshIPv6GuardStatus()
	if a.ipv6GuardStatus != "已启用 · 保护未应用，状态未知" {
		t.Fatalf("missing ledger without default route: %q", a.ipv6GuardStatus)
	}
	if got := a.ipv6GuardDetail(); got != "保护未应用：未找到有效的保护记录，当前状态未知" {
		t.Fatalf("missing ledger unknown detail: %q", got)
	}

	// 台账读取失败与缺失同等处理，不能声称没有默认路由。
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.snapshot = network.Snapshot{IPv6Routes: []network.Route{defaultRoute}}
	a.refreshIPv6GuardStatus()
	if a.ipv6GuardStatus != "已启用 · 仍有 IPv6 默认路由未受保护" {
		t.Fatalf("unreadable ledger with default route: %q", a.ipv6GuardStatus)
	}

	// 台账有效：按台账显示已移除路由。
	state := ipv6EgressGuardState{
		Version:    ipv6EgressGuardStateVersion,
		AdapterIDs: []string{"wifi"},
		Routes:     []ipv6GuardRoute{{InterfaceID: "wifi", Prefix: "::/0", NextHop: "fe80::1"}},
	}
	if err := saveIPv6EgressGuardState(path, state); err != nil {
		t.Fatal(err)
	}
	a.snapshot = network.Snapshot{IPv6Routes: []network.Route{{InterfaceID: "wifi", Prefix: "::/0", NextHop: "fe80::9"}}}
	a.refreshIPv6GuardStatus()
	if a.ipv6GuardStatus != "已启用 · 已移除 IPv6 默认路由" {
		t.Fatalf("valid ledger with routes: %q", a.ipv6GuardStatus)
	}
	if got := a.ipv6GuardDetail(); got != "已移除默认路由并关闭 IPv6 路由发现" {
		t.Fatalf("valid ledger detail: %q", got)
	}

	// 台账有效且没有备份路由：显示已关闭路由发现。
	state.Routes = nil
	if err := saveIPv6EgressGuardState(path, state); err != nil {
		t.Fatal(err)
	}
	a.refreshIPv6GuardStatus()
	if a.ipv6GuardStatus != "已启用 · 已关闭 IPv6 路由发现" {
		t.Fatalf("valid ledger without routes: %q", a.ipv6GuardStatus)
	}
}

func TestIPv6GuardKeepsFlagPendingWhenRouterDiscoveryInterfaceMissing(t *testing.T) {
	root := t.TempDir()
	fake := ipv6GuardFixture()
	if err := reconcileIPv6EgressGuard(root, true, []string{"wired"}, fake.ops()); err != nil {
		t.Fatal(err)
	}
	// Simulate adapter disappearing between SetIgnoreDefaultRoutes and SetRouterDiscovery.
	delete(fake.rd, "wired")
	if err := reconcileIPv6EgressGuard(root, false, nil, fake.ops()); err != nil {
		t.Fatalf("disable failed when RouterDiscovery missing: %v", err)
	}
	state, exists := readIPv6GuardState(t, root)
	if !exists || len(state.Pending) != 1 || state.Pending[0].InterfaceID != "wired" {
		t.Fatalf("flag dropped instead of moved to Pending: state=%+v exists=%t", state, exists)
	}
	// Still missing during retryPendingIPv6Flags: must stay in Pending.
	if err := reconcileIPv6EgressGuard(root, false, nil, fake.ops()); err != nil {
		t.Fatalf("retry while RD missing failed: %v", err)
	}
	state, exists = readIPv6GuardState(t, root)
	if !exists || len(state.Pending) != 1 {
		t.Fatalf("flag dropped during pending retry: state=%+v exists=%t", state, exists)
	}
	// Once RD returns, retry restores it and clears Pending.
	fake.rd["wired"] = network.IPv6RouterDiscoveryDisabled
	if err := reconcileIPv6EgressGuard(root, false, nil, fake.ops()); err != nil {
		t.Fatalf("retry after RD returned failed: %v", err)
	}
	if fake.rd["wired"] != network.IPv6RouterDiscoveryEnabled {
		t.Fatalf("RD=%d, want enabled", fake.rd["wired"])
	}
	if _, exists := readIPv6GuardState(t, root); exists {
		t.Fatal("state file not removed after pending retry succeeded")
	}
}
