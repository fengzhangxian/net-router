package app

import (
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"net-router/internal/network"
)

func TestGatewayNeighborRowLayout(t *testing.T) {
	var row gatewayNeighborRow
	got := [...]uintptr{
		unsafe.Sizeof(row), unsafe.Offsetof(row.Address), unsafe.Offsetof(row.InterfaceIndex),
		unsafe.Offsetof(row.InterfaceLUID), unsafe.Offsetof(row.PhysicalAddress),
		unsafe.Offsetof(row.PhysicalAddressLength), unsafe.Offsetof(row.State),
		unsafe.Offsetof(row.Flags), unsafe.Offsetof(row.ReachabilityTime),
	}
	want := [...]uintptr{88, 0, 28, 32, 40, 72, 76, 80, 84}
	if got != want {
		t.Fatalf("MIB_IPNET_ROW2 layout = %v; want %v", got, want)
	}
}

func TestGatewayProbeTimeoutAllowsSlowARP(t *testing.T) {
	if gatewayProbeTimeout < 6*time.Second {
		t.Fatalf("gatewayProbeTimeout = %s; want >= 6s", gatewayProbeTimeout)
	}
}

func TestGatewayProbeResultClassification(t *testing.T) {
	for _, tt := range []struct {
		name   string
		status windows.Errno
		index  uint32
		length uint32
		want   gatewayProbeResult
	}{
		{"resolved", 0, 3, 6, gatewayProbeReachable},
		{"different interface", 0, 4, 6, gatewayProbeUnknown},
		{"missing MAC", 0, 3, 0, gatewayProbeUnknown},
		{"invalid MAC length", 0, 3, 33, gatewayProbeUnknown},
		{"unreachable", windows.ERROR_BAD_NET_NAME, 3, 0, gatewayProbeUnreachable},
		{"missing adapter", windows.ERROR_NOT_FOUND, 3, 0, gatewayProbeUnknown},
		{"unsupported", windows.ERROR_NOT_SUPPORTED, 3, 0, gatewayProbeUnknown},
		{"system timeout", windows.ERROR_TIMEOUT, 3, 0, gatewayProbeUnknown},
	} {
		t.Run(tt.name, func(t *testing.T) {
			row := gatewayNeighborRow{InterfaceIndex: tt.index, PhysicalAddressLength: tt.length}
			if got := classifyIPv4GatewayProbe(tt.status, 3, row); got != tt.want {
				t.Fatalf("result = %d; want %d", got, tt.want)
			}
		})
	}
}

func TestGatewayProbeTimeoutKeepsInFlightSlots(t *testing.T) {
	var limiter gatewayProbeLimiter
	finish := make(chan struct{})
	defer close(finish)
	block := func() gatewayProbeResult {
		<-finish
		return gatewayProbeReachable
	}
	for i := uint32(0); i < gatewayProbeMaxInFlight; i++ {
		if got := limiter.run(i+1, time.Now().Add(time.Millisecond), block); got != gatewayProbeUnknown {
			t.Fatalf("timed-out probe result = %d; want unknown", got)
		}
		notBlocked := func() gatewayProbeResult { return gatewayProbeReachable }
		if got := limiter.run(i+1, time.Now().Add(time.Second), notBlocked); got != gatewayProbeUnknown {
			t.Fatalf("duplicate probe result = %d; want unknown", got)
		}
	}
	if got := limiter.run(gatewayProbeMaxInFlight+1, time.Now().Add(time.Second), func() gatewayProbeResult {
		return gatewayProbeReachable
	}); got != gatewayProbeUnknown {
		t.Fatalf("over-capacity probe result = %d; want unknown", got)
	}
}

// This opt-in check sends ARP only to the local gateway supplied by the tester.
func TestLocalIPv4GatewayProbe(t *testing.T) {
	spec := os.Getenv("NET_ROUTER_TEST_IPV4_GATEWAY")
	if spec == "" {
		t.Skip("set NET_ROUTER_TEST_IPV4_GATEWAY to interfaceIndex,gateway to run a live ARP probe")
	}
	indexText, gatewayText, _ := strings.Cut(spec, ",")
	index, indexErr := strconv.Atoi(indexText)
	gateway, gatewayErr := netip.ParseAddr(gatewayText)
	if indexErr != nil || gatewayErr != nil || index <= 0 || !gateway.Is4() {
		t.Fatalf("invalid NET_ROUTER_TEST_IPV4_GATEWAY: %q", spec)
	}
	started := time.Now()
	got := probeIPv4Gateway(index, gateway)
	t.Logf("interface %d gateway %s: result %d in %s", index, gateway, got, time.Since(started))
	if got != gatewayProbeReachable {
		t.Fatal("expected a reachable IPv4 gateway")
	}
}

// Opt-in live check verifying WindowsNetwork.Snapshot speed/DNS and interface-bound
// IP_UNICAST_IF upstream probing on the host's physical adapters.
func TestLocalIPv4UpstreamProbe(t *testing.T) {
	if os.Getenv("NET_ROUTER_TEST_IPV4_UPSTREAM") == "" {
		t.Skip("set NET_ROUTER_TEST_IPV4_UPSTREAM=1 to run a live snapshot + upstream probe")
	}
	started := time.Now()
	snapshot, err := (network.WindowsNetwork{}).Snapshot()
	elapsed := time.Since(started)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("Snapshot took %s (adapters=%d routes=%d)", elapsed, len(snapshot.Adapters), len(snapshot.Routes))
	for _, a := range snapshot.Adapters {
		if a.Kind != "Ethernet" && a.Kind != "Wi-Fi" {
			continue
		}
		target, _ := defaultGatewayTarget(snapshot, a.ID)
		t.Logf("adapter=%s kind=%s up=%t idx=%d gw=%s src=%s dns=%v", a.Name, a.Kind, a.Up, a.Index, target.address, target.source, a.DNS)
		if !target.address.IsValid() || !target.source.IsValid() {
			continue
		}
		t0 := time.Now()
		stays := ipForwardRouteStaysOnInterface(target.index, target.source, netip.MustParseAddr("223.5.5.5"))
		got := probeIPv4Upstream(int(target.index), target.source, defaultLineProbeTargets)
		t.Logf("  upstream probe(%s, idx=%d, src=%s, routeStays=%t) = %d in %s", a.Name, target.index, target.source, stays, got, time.Since(t0))
		if stays {
			if got != gatewayProbeReachable {
				t.Errorf("adapter %s (%s) upstream probe = %d, want reachable", a.Name, target.source, got)
			}
			t1 := time.Now()
			bad := dialIPv4UpstreamTargets(target.index, target.source, []string{"192.0.2.1:443"}, 800*time.Millisecond)
			t.Logf("  blackhole probe(%s, idx=%d) = %d in %s", a.Name, target.index, bad, time.Since(t1))
			if bad != gatewayProbeUnreachable {
				t.Errorf("adapter %s blackhole probe = %d, want unreachable", a.Name, bad)
			}
		} else if got != gatewayProbeUnknown {
			t.Errorf("adapter %s (route escapes interface) upstream probe = %d, want unknown", a.Name, got)
		}
	}
}
