//go:build windows

package app

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"net-router/internal/network"
)

func runtimeTestPolicy() *managedDNSRuntime {
	settings := AppSettings{ManagedDNS: ManagedDNSSettings{Enabled: true, ListenAddress: "127.0.0.1:15353", QueryTimeoutMilliseconds: 1000, MaxConcurrent: 4, MaxPublishedAddresses: 100}}
	return &managedDNSRuntime{settings: settings.ManagedDNS, appSettings: settings, rules: []RouteRule{{ID: "test", Enabled: true, Kind: "domain", Match: "example", DNS: "192.0.2.53"}}, snapshot: func() (network.Snapshot, error) { return network.Snapshot{}, nil }, exchangeUpstream: func(_ context.Context, wire []byte, _ string) ([]byte, error) { return managedTestResponse(wire, nil) }}
}

func TestManagedDNSRuntimeRejectsSelfUpstream(t *testing.T) {
	for _, server := range []string{"127.0.0.1", "127.0.0.1:53", "[::ffff:127.0.0.1]:53", "https://127.0.0.1:53/dns-query"} {
		if err := managedDNSCheckUpstream(server, "127.0.0.1:53"); err == nil {
			t.Errorf("accepted self upstream %s", server)
		}
	}
	for _, server := range []string{"192.0.2.53", "127.0.0.1:54", "https://dns.example/dns-query"} {
		if err := managedDNSCheckUpstream(server, "127.0.0.1:53"); err != nil {
			t.Errorf("rejected upstream %s: %v", server, err)
		}
	}
}

func TestManagedDNSRuntimeFailureNeverPublishesAnswer(t *testing.T) {
	for _, kind := range []string{"route conflict", "unsafe address", "snapshot failed"} {
		t.Run(kind, func(t *testing.T) {
			r := runtimeTestPolicy()
			r.publish = func(context.Context, string, network.Snapshot, []RouteRule, string, []netip.Addr, AppSettings) error {
				return errors.New("route conflict")
			}
			if kind == "unsafe address" {
				r.exchangeUpstream = func(_ context.Context, wire []byte, _ string) ([]byte, error) {
					return managedTestResponse(wire, []dnsmessage.Resource{managedTestA("other.example.", [4]byte{198, 18, 0, 7}, 30)})
				}
				r.publish = func(context.Context, string, network.Snapshot, []RouteRule, string, []netip.Addr, AppSettings) error {
					t.Error("unsafe address reached publisher")
					return nil
				}
			}
			if kind == "snapshot failed" {
				r.snapshot = func() (network.Snapshot, error) { return network.Snapshot{}, errors.New("snapshot failed") }
			}
			config := managedTestConfig()
			config.Exchange = r.exchange
			config.Prepare = r.prepare
			server := managedTestStart(t, config)
			conn := managedTestUDP(t, server)
			if _, err := conn.Write(managedTestQuery(t, dnsmessage.TypeA)); err != nil {
				t.Fatal(err)
			}
			answer := managedTestRead(t, conn)
			if answer.RCode != dnsmessage.RCodeServerFailure || len(answer.Answers) != 0 || len(answer.Additionals) != 0 {
				t.Fatalf("unsafe response: %+v", answer)
			}
		})
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestManagedDNSRuntimeRootRequiresSafeHostAddresses(t *testing.T) {
	for _, cached := range [][]string{nil, {"192.0.2.0/24"}, {"127.0.0.1/32"}, {"198.18.0.1/32"}, {"255.255.255.255/32"}} {
		r := runtimeTestPolicy()
		r.rules[0].LastAddress = cached
		r.exchangeUpstream = func(context.Context, []byte, string) ([]byte, error) { return nil, errors.New("unavailable") }
		r.publishBatch = func(context.Context, []RouteRule, []managedDNSAnswer, AppSettings) (managedDNSBatchResult, error) {
			t.Error("unsafe cache reached publisher")
			return managedDNSBatchResult{}, nil
		}
		// 单条域名解析失败只跳过该域名：缓存地址从不作为应答发布。
		if err := r.prepareRoots(network.Snapshot{}); err != nil {
			t.Fatalf("cache %v aborted preparation: %v", cached, err)
		}
		if !equalStrings(r.rules[0].LastAddress, cached) {
			t.Fatalf("skipped domain lost retention state: %v", r.rules[0].LastAddress)
		}
	}
}

func TestManagedDNSRuntimeRootIncludesAdditionalAndPreservesOnConflict(t *testing.T) {
	r := runtimeTestPolicy()
	r.rules[0].LastAddress = []string{"192.0.2.99/32"}
	r.exchangeUpstream = func(_ context.Context, wire []byte, _ string) ([]byte, error) {
		return managedTestResponse(wire, []dnsmessage.Resource{managedTestA("other.example.", [4]byte{192, 0, 2, 11}, 60)})
	}
	r.publishBatch = func(_ context.Context, _ []RouteRule, answers []managedDNSAnswer, _ AppSettings) (managedDNSBatchResult, error) {
		if len(answers) != 1 || len(answers[0].addresses) != 2 {
			t.Fatalf("additional was not prepared: %v", answers)
		}
		return managedDNSBatchResult{}, errors.New("route conflict")
	}
	if err := r.prepareRoots(network.Snapshot{}); err == nil {
		t.Fatal("conflict accepted")
	}
	if r.rules[0].LastAddress[0] != "192.0.2.99/32" {
		t.Fatal("failed publication changed cached policy")
	}
}

// Windows CreateIpForwardEntry2 rejects duplicate routes. Model that behavior
// rather than the permissive map overwrite used by the generic fake operator.
type runtimeNoDuplicateRoutes struct{ *failingManagedRouteOperator }

func (o runtimeNoDuplicateRoutes) Add(s network.Snapshot, route ManagedNetworkRoute) error {
	if _, exists := o.routes[route.Prefix+"|"+route.NextHop]; exists {
		return errors.New("route already exists")
	}
	return o.failingManagedRouteOperator.Add(s, route)
}

func TestManagedDNSRuntimeRootsPublishOnceWithSingleSnapshot(t *testing.T) {
	root, initial, rules, settings, routeOp, guardOp := publicationFixture(t)
	r := runtimeTestPolicy()
	r.root = root
	settings.ManagedDNS = r.settings
	r.appSettings = settings
	rules[0].DNS = "192.0.2.53"
	second := rules[0]
	second.ID = "second"
	second.Match = "second.test"
	r.rules = append(rules, second)
	snapshots := 0
	var exchanges int64
	r.snapshot = func() (network.Snapshot, error) {
		snapshots++
		fresh := initial
		fresh.Routes = append([]network.Route(nil), initial.Routes...)
		for _, route := range routeOp.routes {
			fresh.Routes = append(fresh.Routes, network.Route{InterfaceID: route.InterfaceID, Prefix: route.Prefix, NextHop: route.NextHop})
		}
		return fresh, nil
	}
	r.exchangeUpstream = func(_ context.Context, wire []byte, _ string) ([]byte, error) {
		// 两个根域名并发解析：计数用原子操作，地址按域名固定，避免竞态。
		atomic.AddInt64(&exchanges, 1)
		var response dnsmessage.Message
		if err := response.Unpack(wire); err != nil {
			return nil, err
		}
		response.Response = true
		name := response.Questions[0].Name.String()
		ip := [4]byte{203, 0, 113, 1}
		if strings.HasPrefix(name, "second") {
			ip[3] = 2
		}
		response.Answers = []dnsmessage.Resource{managedTestA(name, ip, 30)}
		return response.Pack()
	}
	r.publishBatch = func(ctx context.Context, rules []RouteRule, answers []managedDNSAnswer, settings AppSettings) (managedDNSBatchResult, error) {
		return publishManagedDNSBatchWithOperators(ctx, root, network.Snapshot{}, rules, answers, settings, runtimeNoDuplicateRoutes{routeOp}, guardOp, r.snapshot)
	}
	if err := r.prepareRoots(initial); err != nil {
		t.Fatal(err)
	}
	// 两个根域名合计一次持锁、一次快照、一次保护替换、一次路由对账。
	if snapshots != 1 || atomic.LoadInt64(&exchanges) != 2 || len(routeOp.routes) != 2 || routeOp.addCalls != 2 || guardOp.writes != 1 {
		t.Fatalf("snapshots=%d exchanges=%d routes=%d addCalls=%d guardWrites=%d", snapshots, exchanges, len(routeOp.routes), routeOp.addCalls, guardOp.writes)
	}
}

func TestManagedDNSRuntimeRootsPublishDespitePartialFailure(t *testing.T) {
	root, initial, rules, settings, routeOp, guardOp := publicationFixture(t)
	r := runtimeTestPolicy()
	r.root = root
	settings.ManagedDNS = r.settings
	r.appSettings = settings
	rules[0].DNS = "192.0.2.53"
	second := rules[0]
	second.ID = "second"
	second.Match = "second.test"
	second.DNS = "192.0.2.54"
	r.rules = append(rules, second)
	r.snapshot = func() (network.Snapshot, error) { return initial, nil }
	// 第一个域名上游不可达，第二个域名正常：整批仍必须发布成功。
	r.exchangeUpstream = func(_ context.Context, wire []byte, _ string) ([]byte, error) {
		var request dnsmessage.Message
		if err := request.Unpack(wire); err != nil {
			return nil, err
		}
		if strings.HasPrefix(request.Questions[0].Name.String(), "example") {
			return nil, errors.New("upstream unavailable")
		}
		request.Response = true
		request.Answers = []dnsmessage.Resource{managedTestA(request.Questions[0].Name.String(), [4]byte{203, 0, 113, 9}, 30)}
		return request.Pack()
	}
	r.publishBatch = func(ctx context.Context, rules []RouteRule, answers []managedDNSAnswer, settings AppSettings) (managedDNSBatchResult, error) {
		return publishManagedDNSBatchWithOperators(ctx, root, network.Snapshot{}, rules, answers, settings, runtimeNoDuplicateRoutes{routeOp}, guardOp, r.snapshot)
	}
	if err := r.prepareRoots(initial); err != nil {
		t.Fatalf("partial failure aborted preparation: %v", err)
	}
	if len(routeOp.routes) != 1 || guardOp.writes != 1 {
		t.Fatalf("surviving root was not published: routes=%d writes=%d", len(routeOp.routes), guardOp.writes)
	}
	if len(r.rules[0].LastAddress) != 0 {
		t.Fatalf("failed root claimed an address: %v", r.rules[0].LastAddress)
	}
}

// 目标网卡离线而跳过发布的域名不写入本次解析结果，最近地址缓存保持原值，
// 供离线回退与保护推导继续使用；其余域名照常更新并发布。
func TestManagedDNSRuntimeRootsKeepCacheForSkippedOfflineTarget(t *testing.T) {
	root, initial, rules, settings, routeOp, guardOp := publicationFixture(t)
	r := runtimeTestPolicy()
	r.root = root
	settings.ManagedDNS = r.settings
	r.appSettings = settings
	rules[0].DNS = "192.0.2.53"
	offline := rules[0]
	offline.ID = "offline"
	offline.Match = "offline.test"
	offline.TargetID = "offline"
	offline.TargetName = "Offline"
	offline.LastAddress = []string{"192.0.2.99/32"}
	cached := append([]string(nil), offline.LastAddress...)
	r.rules = append(rules, offline)
	initial.Adapters = append(initial.Adapters, network.Adapter{ID: "offline", Name: "Offline", Index: 4, LUID: 12})
	r.snapshot = func() (network.Snapshot, error) { return initial, nil }
	r.exchangeUpstream = func(_ context.Context, wire []byte, _ string) ([]byte, error) {
		var response dnsmessage.Message
		if err := response.Unpack(wire); err != nil {
			return nil, err
		}
		response.Response = true
		name := response.Questions[0].Name.String()
		ip := [4]byte{203, 0, 113, 1}
		if strings.HasPrefix(name, "offline") {
			ip[3] = 2
		}
		response.Answers = []dnsmessage.Resource{managedTestA(name, ip, 30)}
		return response.Pack()
	}
	r.publishBatch = func(ctx context.Context, rules []RouteRule, answers []managedDNSAnswer, settings AppSettings) (managedDNSBatchResult, error) {
		return publishManagedDNSBatchWithOperators(ctx, root, network.Snapshot{}, rules, answers, settings, runtimeNoDuplicateRoutes{routeOp}, guardOp, r.snapshot)
	}
	if err := r.prepareRoots(initial); err != nil {
		t.Fatalf("offline target aborted preparation: %v", err)
	}
	if !equalStrings(r.rules[1].LastAddress, cached) {
		t.Fatalf("skipped domain cache overwritten: %v", r.rules[1].LastAddress)
	}
	if len(r.rules[0].LastAddress) != 1 || r.rules[0].LastAddress[0] != "203.0.113.1/32" {
		t.Fatalf("published domain cache=%v", r.rules[0].LastAddress)
	}
	if len(routeOp.routes) != 1 || guardOp.writes != 1 {
		t.Fatalf("routes=%v guardWrites=%d", routeOp.routes, guardOp.writes)
	}
}

func TestManagedDNSRuntimeRootSnapshotFailureDoesNotPublish(t *testing.T) {
	r := runtimeTestPolicy()
	failure := errors.New("fresh snapshot unavailable")
	r.snapshot = func() (network.Snapshot, error) { return network.Snapshot{}, failure }
	r.publishBatch = func(ctx context.Context, rules []RouteRule, answers []managedDNSAnswer, settings AppSettings) (managedDNSBatchResult, error) {
		return publishManagedDNSBatchWithOperators(ctx, r.root, network.Snapshot{}, rules, answers, settings, windowsManagedRouteOperator{}, windowsTargetGuardOperator{}, r.snapshot)
	}
	if err := r.prepareRoots(network.Snapshot{}); !errors.Is(err, failure) {
		t.Fatalf("error=%v", err)
	}
}

func TestManagedDNSRuntimeCancellation(t *testing.T) {
	r := runtimeTestPolicy()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r.snapshot = func() (network.Snapshot, error) {
		t.Error("snapshot after cancellation")
		return network.Snapshot{}, nil
	}
	if err := r.prepare(ctx, "service.example", []netip.Addr{netip.MustParseAddr("192.0.2.1")}, time.Second); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	r.exchangeUpstream = func(context.Context, []byte, string) ([]byte, error) {
		t.Error("exchange after cancellation")
		return nil, nil
	}
	if _, err := r.exchange(ctx, managedTestQuery(t, dnsmessage.TypeA)); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func runtimeTestFreeAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	return address
}

// 发布提交与策略切换共享同一把发布锁；持锁后发现策略代次变化必须失败关闭，
// 否则已停用的规则仍会发布新地址（P1-D）。
func TestManagedDNSRuntimeRejectsStalePolicy(t *testing.T) {
	root, initial, rules, _, routeOp, guardOp := publicationFixture(t)
	r := runtimeTestPolicy()
	r.root = root
	r.rules = rules
	ctx, current, currentSettings := r.publicationPolicy(context.Background())
	provider := func() (network.Snapshot, error) {
		// 快照读取期间用户停用了规则并成功应用：代次前进。
		r.mu.Lock()
		r.generation++
		r.mu.Unlock()
		return initial, nil
	}
	_, err := publishManagedDNSBatchWithOperators(ctx, root, network.Snapshot{}, current, []managedDNSAnswer{{domain: "child.example.test", addresses: publicationAddresses("203.0.113.7")}}, currentSettings, routeOp, guardOp, provider)
	if err == nil || !strings.Contains(err.Error(), "managed DNS policy changed") {
		t.Fatalf("stale policy committed: %v", err)
	}
	if guards := guardOp.writes; guards != 0 || routeOp.addCalls != 0 {
		t.Fatalf("mutated after policy change: writes=%d adds=%d", guards, routeOp.addCalls)
	}
	if _, statErr := os.Stat(filepath.Join(root, managedDNSPublicationFileName)); !os.IsNotExist(statErr) {
		t.Fatalf("ledger written after policy change: %v", statErr)
	}
}

// 规则被禁用并成功应用后，先前已取得策略副本的发布必须失败关闭；
// 策略切换与发布提交共用发布锁，切换会等待在途提交完成（P1-D）。
func TestManagedDNSRuntimePolicySwitchBlocksStalePublication(t *testing.T) {
	root, initial, rules, _, routeOp, guardOp := publicationFixture(t)
	r := runtimeTestPolicy()
	r.root = root
	r.rules = rules
	// 查询侧先取得当前策略副本（代次 G）。
	staleCtx, staleRules, staleSettings := r.publicationPolicy(context.Background())
	// 用户禁用规则并应用：监听参数不变，因此就地换策略。
	if err := r.updatePolicy(nil, "", r.appSettings); err != nil {
		t.Fatal(err)
	}
	_, err := publishManagedDNSBatchWithOperators(staleCtx, root, initial, staleRules, []managedDNSAnswer{{domain: "child.example.test", addresses: publicationAddresses("203.0.113.7")}}, staleSettings, routeOp, guardOp, func() (network.Snapshot, error) { return initial, nil })
	if err == nil || !strings.Contains(err.Error(), "managed DNS policy changed") {
		t.Fatalf("disabled rule still published: %v", err)
	}
	if guardOp.writes != 0 || routeOp.addCalls != 0 {
		t.Fatal("installed network objects for disabled rule")
	}
	// 切换必须等发布锁：在途提交先完成，切换后才推进代次。
	unlock, ok := TryLockManagedDNSPublication()
	if !ok {
		t.Fatal("gate busy")
	}
	done := make(chan error, 1)
	go func() { done <- r.updatePolicy(rules, "", r.appSettings) }()
	select {
	case err := <-done:
		t.Fatalf("policy switched while publication gate held: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("policy switch never completed")
	}
	// 切换后的新代次可以正常发布。
	ctx, current, currentSettings := r.publicationPolicy(context.Background())
	if _, err = publishManagedDNSBatchWithOperators(ctx, root, initial, current, []managedDNSAnswer{{domain: "child.example.test", addresses: publicationAddresses("203.0.113.7")}}, currentSettings, routeOp, guardOp, func() (network.Snapshot, error) { return initial, nil }); err != nil {
		t.Fatalf("fresh policy rejected: %v", err)
	}
}

func TestManagedDNSRuntimeLifecycle(t *testing.T) {
	root := t.TempDir()
	r := runtimeTestPolicy()
	settings := r.appSettings
	settings.ManagedDNS.ListenAddress = runtimeTestFreeAddress(t)
	t.Cleanup(func() { settings.ManagedDNS.Enabled = false; _, _ = ensureManagedDNSRuntime(root, settings, nil, "") })
	first, err := ensureManagedDNSRuntime(root, settings, r.rules, "")
	if err != nil {
		t.Fatal(err)
	}
	blocked, bindErr := net.Listen("tcp", "127.0.0.1:0")
	if bindErr != nil {
		t.Fatal(bindErr)
	}
	failedSettings := settings
	failedSettings.ManagedDNS.ListenAddress = blocked.Addr().String()
	if _, failErr := ensureManagedDNSRuntime(root, failedSettings, nil, ""); failErr == nil {
		t.Fatal("occupied replacement listener succeeded")
	}
	blocked.Close()
	managedDNSRuntimes.Lock()
	retained := managedDNSRuntimes.items[root]
	managedDNSRuntimes.Unlock()
	if retained != first {
		t.Fatal("failed replacement discarded active policy")
	}
	settings.ManagedDNS.MaxConcurrent++
	second, err := ensureManagedDNSRuntime(root, settings, r.rules, "")
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatal("listener parameters not replaced")
	}
	settings.ManagedDNS.ListenAddress = runtimeTestFreeAddress(t)
	third, err := ensureManagedDNSRuntime(root, settings, r.rules, "")
	if err != nil {
		t.Fatal(err)
	}
	if third == second {
		t.Fatal("listener address not replaced")
	}
	rebound, err := net.Listen("tcp", second.settings.ListenAddress)
	if err != nil {
		t.Fatalf("old listener leaked: %v", err)
	}
	rebound.Close()
	settings.ManagedDNS.Enabled = false
	if _, err = ensureManagedDNSRuntime(root, settings, nil, ""); err != nil {
		t.Fatal(err)
	}
	rebound, err = net.Listen("tcp", third.settings.ListenAddress)
	if err != nil {
		t.Fatalf("disabled listener leaked: %v", err)
	}
	rebound.Close()
}

func TestManagedDNSRuntimeUnretiresOnDifferentAddressStartFailure(t *testing.T) {
	root := t.TempDir()
	r := runtimeTestPolicy()
	settings := r.appSettings
	settings.ManagedDNS.ListenAddress = runtimeTestFreeAddress(t)
	t.Cleanup(func() { _ = stopManagedDNSRuntime(root) })

	first, err := ensureManagedDNSRuntime(root, settings, r.rules, "")
	if err != nil {
		t.Fatal(err)
	}
	blocked, bindErr := net.Listen("tcp", "127.0.0.1:0")
	if bindErr != nil {
		t.Fatal(bindErr)
	}
	defer blocked.Close()

	failedSettings := settings
	failedSettings.ManagedDNS.ListenAddress = blocked.Addr().String()
	if _, failErr := ensureManagedDNSRuntime(root, failedSettings, r.rules, ""); failErr == nil {
		t.Fatal("occupied replacement listener succeeded")
	}
	// The retained listener must be unretired so its policy check still passes.
	ctx, _, _ := first.publicationPolicy(context.Background())
	check, ok := ctx.Value(managedDNSPolicyContextKey{}).(func() error)
	if !ok {
		t.Fatal("missing policy check in context")
	}
	if err := check(); err != nil {
		t.Fatalf("retained listener remained retired after failed replacement: %v", err)
	}
}

func TestManagedDNSRuntimePrepareRootsFiltersIPv4Response(t *testing.T) {
	r := runtimeTestPolicy()
	var published []managedDNSAnswer
	r.exchangeUpstream = func(_ context.Context, wire []byte, _ string) ([]byte, error) {
		var req dnsmessage.Message
		if err := req.Unpack(wire); err != nil {
			return nil, err
		}
		name := req.Questions[0].Name
		resp := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: req.ID, Response: true, RecursionDesired: true, RecursionAvailable: true},
			Questions: req.Questions,
			Answers: []dnsmessage.Resource{
				managedTestA(name.String(), [4]byte{203, 0, 113, 55}, 120),
				// RRSIG (type 46) must be stripped by managedDNSIPv4Response before managedDNSAddresses.
				{Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.Type(46), Class: dnsmessage.ClassINET, TTL: 120}, Body: &dnsmessage.UnknownResource{Type: dnsmessage.Type(46), Data: []byte{1, 2}}},
			},
		}
		return resp.Pack()
	}
	r.publishBatch = func(_ context.Context, _ []RouteRule, answers []managedDNSAnswer, _ AppSettings) (managedDNSBatchResult, error) {
		published = append(published, answers...)
		return managedDNSBatchResult{}, nil
	}
	if err := r.prepareRoots(network.Snapshot{}); err != nil {
		t.Fatalf("prepareRoots failed on DNSSEC-signed response: %v", err)
	}
	if len(published) != 1 || len(published[0].addresses) != 1 || published[0].ttl != 120*time.Second {
		t.Fatalf("published=%+v, want 1 answer with ttl=120s", published)
	}
}

func TestManagedDNSRuntimeStopRetiresAndCloses(t *testing.T) {
	root := t.TempDir()
	r := runtimeTestPolicy()
	settings := r.appSettings
	settings.ManagedDNS.ListenAddress = runtimeTestFreeAddress(t)
	active, err := ensureManagedDNSRuntime(root, settings, r.rules, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx, _, _ := active.publicationPolicy(context.Background())
	check := ctx.Value(managedDNSPolicyContextKey{}).(func() error)
	if err := stopManagedDNSRuntime(root); err != nil {
		t.Fatal(err)
	}
	if err := check(); err == nil {
		t.Fatal("stopped runtime did not retire policy")
	}
	rebound, err := net.Listen("tcp", settings.ManagedDNS.ListenAddress)
	if err != nil {
		t.Fatalf("stopped runtime leaked listener: %v", err)
	}
	rebound.Close()
}
