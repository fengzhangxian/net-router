package app

import (
	"net"
	"net/netip"
	"sync"
	"time"
)

type gatewayProbeResult uint8

const (
	gatewayProbeUnknown gatewayProbeResult = iota
	gatewayProbeReachable
	gatewayProbeUnreachable
)

const (
	gatewayProbeTimeout     = 6 * time.Second
	gatewayProbeMaxInFlight = 4
	upstreamProbeTimeout    = 2500 * time.Millisecond
)

// defaultLineProbeTargets are overridable fallback IPv4 endpoints for verifying
// upstream reachability on a physical interface. Callers can replace them via
// AppSettings.LineProbeTargets or disable probing via LineProbeDisabled.
var defaultLineProbeTargets = []string{
	"223.5.5.5:443",
	"1.12.12.12:443",
}

func effectiveLineProbeTargets(settings AppSettings) []string {
	if settings.LineProbeDisabled {
		return nil
	}
	if len(settings.LineProbeTargets) > 0 {
		return append([]string(nil), settings.LineProbeTargets...)
	}
	return append([]string(nil), defaultLineProbeTargets...)
}

// lineProbeExclusionPrefixes returns /32 CIDRs for the active IPv4 probe targets
// so proxy TUN route-exclude-address always bypasses them and never fakes TCP
// handshakes or diverts upstream reachability probes.
func lineProbeExclusionPrefixes(settings AppSettings) []string {
	targets := effectiveLineProbeTargets(settings)
	if len(targets) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(targets))
	out := make([]string, 0, len(targets))
	for _, target := range targets {
		host, _, err := net.SplitHostPort(target)
		if err != nil {
			continue
		}
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is4() {
			continue
		}
		prefix := netip.PrefixFrom(addr.Unmap(), 32).String()
		if _, dup := seen[prefix]; dup {
			continue
		}
		seen[prefix] = struct{}{}
		out = append(out, prefix)
	}
	return out
}

type gatewayProbeLimiter struct {
	mu       sync.Mutex
	inFlight map[uint32]struct{}
}

var (
	gatewayProbes  gatewayProbeLimiter
	upstreamProbes gatewayProbeLimiter
)

func (p *gatewayProbeLimiter) run(index uint32, deadline time.Time, probe func() gatewayProbeResult) gatewayProbeResult {
	p.mu.Lock()
	if _, busy := p.inFlight[index]; busy || len(p.inFlight) >= gatewayProbeMaxInFlight {
		p.mu.Unlock()
		return gatewayProbeUnknown
	}
	if p.inFlight == nil {
		p.inFlight = make(map[uint32]struct{})
	}
	p.inFlight[index] = struct{}{}
	p.mu.Unlock()

	done := make(chan gatewayProbeResult, 1)
	go func() {
		result := probe()
		p.mu.Lock()
		delete(p.inFlight, index)
		p.mu.Unlock()
		done <- result
	}()
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case result := <-done:
		return result
	case <-timer.C:
		return gatewayProbeUnknown
	}
}
