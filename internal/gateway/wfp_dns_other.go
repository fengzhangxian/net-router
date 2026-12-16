//go:build !windows

package gateway

const dnsHealthcheckProbeDomainKey = "healthcheck.netrouter.invalid"

type dnsWFPGuard struct{}

func openDNSPermitWFP(string, uint64) (*dnsWFPGuard, error) {
	return nil, nil
}

func openDNSPermitWFPWithPriority(string, uint64, bool) (*dnsWFPGuard, error) {
	return nil, nil
}

func (g *dnsWFPGuard) Close() {}

func probeLoopbackDNSReachable(string) error {
	return nil
}
