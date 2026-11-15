package app

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestWifiErrorCodesIgnoreLocalizedMessages(t *testing.T) {
	for _, label := range []string{"拒绝访问", "Access is denied", "Zugriff verweigert", "arbitrary"} {
		for _, code := range []windows.Errno{windows.ERROR_ACCESS_DENIED, windows.ERROR_SERVICE_NOT_ACTIVE, windows.ERROR_INVALID_STATE} {
			wrapped := fmt.Errorf("%s: %w", label, code)
			got := classifyWifiConnectError(wrapped, false)
			if errors.Is(got, ErrDesktopLocationRequired) != (code == windows.ERROR_ACCESS_DENIED) {
				t.Fatalf("%s/%d: %v", label, code, got)
			}
			if !errors.Is(got, code) {
				t.Fatalf("lost code %d", code)
			}
			if errors.Is(classifyWifiConnectError(wrapped, true), ErrDesktopLocationRequired) {
				t.Fatal("enabled location misclassified")
			}
		}
	}
	if errors.Is(classifyWifiConnectError(errors.New("Access is denied 位置权限"), false), ErrDesktopLocationRequired) {
		t.Fatal("classified text instead of code")
	}
}

func TestWifiNativeConnectionLayout(t *testing.T) {
	var p wlanConnectionParameters
	ptr := unsafe.Sizeof(uintptr(0))
	if unsafe.Offsetof(p.Profile) != ptr || unsafe.Offsetof(p.SSID) != 2*ptr || unsafe.Offsetof(p.DesiredBssidList) != 3*ptr || unsafe.Offsetof(p.BssType) != 4*ptr {
		t.Fatalf("incorrect WLAN_CONNECTION_PARAMETERS layout: %#v", p)
	}
}

func TestMTUReturnCodeClassification(t *testing.T) {
	for _, tc := range []struct {
		code uint32
		want mtuProbeOutcome
	}{{0, mtuProbeReply}, {11009, mtuProbeTooBig}, {10040, mtuProbeTooBig}, {11010, mtuProbeTimeout}, {11003, mtuProbeUnreachable}, {11001, mtuProbeUnreachable}} {
		if got := classifyMTUStatus(tc.code); got != tc.want {
			t.Fatalf("%d: %d != %d", tc.code, got, tc.want)
		}
	}
}

func TestMTUInjectedCodesAndTimeout(t *testing.T) {
	for _, largeCode := range []uint32{11009, 10040, 11010} {
		calls := 0
		got, err := probePathMTU(context.Background(), "unused", 576, 1500, func(_ context.Context, _ string, size int) (mtuProbeOutcome, error) {
			calls++
			if size > 1400 {
				return classifyMTUStatus(largeCode), nil
			}
			return classifyMTUStatus(0), nil
		})
		if err != nil || got != 1400 || calls == 0 {
			t.Fatalf("code %d: MTU=%d, calls=%d, err=%v", largeCode, got, calls, err)
		}
	}
	_, err := probePathMTU(context.Background(), "unused", 576, 1500, func(context.Context, string, int) (mtuProbeOutcome, error) { return classifyMTUStatus(11010), nil })
	if err == nil {
		t.Fatal("all-timeout probe must fail")
	}
	_, err = probePathMTU(context.Background(), "unused", 576, 1500, func(context.Context, string, int) (mtuProbeOutcome, error) {
		return mtuProbeUnreachable, context.Canceled
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation lost: %v", err)
	}
}

func TestOperationKindIndependentOfLabel(t *testing.T) {
	a := newRuleEditTestApp(t)
	for _, kind := range []operationKind{operationRule, operationScheme, operationDNS, operationSubscription, operationConfig, operationSettings} {
		for _, label := range []string{"规则方案订阅配置应用", "Apply settings", "beliebiger Text", ""} {
			a.BeginApplyStatus(kind, label)
			if got := a.ApplyStatusSnapshot(); got.Kind != kind || got.Label != label {
				t.Fatalf("kind/label changed: %+v", got)
			}
		}
	}
}

func TestRuleEditFormErrorIgnoresStatusText(t *testing.T) {
	a := newRuleEditTestApp(t)
	a.busy = true // the add path returns without touching ruleFormError
	a.status = "保存失败"
	a.domainTarget = "example.com"
	a.domainMode = "direct"
	a.saveRuleForm(RuleKindDomain)
	if a.ruleFormError != "" {
		t.Fatalf("rule form error was taken from status text: %q", a.ruleFormError)
	}
}

func TestIPv6GuardDetailIgnoresLocalizedStatus(t *testing.T) {
	a := newRuleEditTestApp(t)
	a.blockIPv6Egress = true
	path := filepath.Join(a.engine.Store.Root, ipv6EgressGuardFileName)
	state := ipv6EgressGuardState{Version: ipv6EgressGuardStateVersion, AdapterIDs: []string{"nic-1"}}
	if err := saveIPv6EgressGuardState(path, state); err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"已移除", "已阻止", "discovery disabled", "beliebiger Text"} {
		a.ipv6GuardStatus = text
		if got := a.ipv6GuardDetail(); got != "已关闭 IPv6 路由发现，系统不会再安装默认路由" {
			t.Fatalf("%q: %s", text, got)
		}
	}
}
