package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"net-router/internal/network"
)

func TestIPv6RouteCheckDoesNotClaimExternalLeakTest(t *testing.T) {
	report := DiagnosticReport{}
	checkIPv6(&report, t.TempDir(), network.Snapshot{}, nil, AppSettings{})
	if len(report.Items) != 1 || report.Items[0].Status == "ok" || !strings.Contains(report.Items[0].Detail, "未执行外网") {
		t.Fatalf("empty routing table misreported as leak-free: %+v", report.Items)
	}
}

func TestProbeDownloadReportsHTTPFailureAndExplicitProxy(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("error response"))
	}))
	defer origin.Close()
	if got := ProbeDownload(context.Background(), origin.URL, 1024); !strings.Contains(got.Error, "503") {
		t.Fatalf("failed HTTP response counted as speed: %+v", got)
	}

	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("proxied content"))
	}))
	defer proxy.Close()
	proxyURL, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	got := probeDownloadWithProxy(context.Background(), "http://not-a-real-host.invalid/speed", 1024, proxyURL)
	if got.Error != "" || got.Bytes != int64(len("proxied content")) {
		t.Fatalf("explicit proxy was not used: %+v", got)
	}
}

