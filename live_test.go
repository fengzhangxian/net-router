package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Opt-in validation only; neither test applies Windows network changes.
func TestLiveProfileWithMihomo(t *testing.T) {
	source := os.Getenv("NET_ROUTER_TEST_PROFILE")
	core := os.Getenv("NET_ROUTER_TEST_CORE")
	if source == "" || core == "" {
		t.Skip("set NET_ROUTER_TEST_PROFILE and NET_ROUTER_TEST_CORE for the optional integration check")
	}
	raw, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	options := profileOptions()
	options.Wired = "以太网"
	out, summary, err := TransformProfile(raw, options)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	profile := filepath.Join(root, "test.yaml")
	if err = os.WriteFile(profile, out, 0600); err != nil {
		t.Fatal(err)
	}
	cache := os.Getenv("NET_ROUTER_TEST_GEODATA")
	if cache != "" {
		for _, name := range []string{"GeoIP.dat", "GeoSite.dat", "geoip.metadb", "ASN.mmdb"} {
			data, x := os.ReadFile(filepath.Join(cache, name))
			if x == nil {
				if x = os.WriteFile(filepath.Join(root, name), data, 0600); x != nil {
					t.Fatal(x)
				}
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, core, "-t", "-f", profile, "-d", root).CombinedOutput()
	if err != nil {
		t.Fatalf("Mihomo configuration validation failed: %v\n%s", err, output)
	}
	t.Logf("Mihomo accepted transformed profile: nodes=%d bound=%d groups=%d rules=%d exclusions=%d", summary.Nodes, summary.Bound, summary.Groups, summary.Rules, summary.Exclusions)
}
