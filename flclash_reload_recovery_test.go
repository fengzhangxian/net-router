package main

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestReloadRecoversLostPatchResponseWithoutReplayingPut(t *testing.T) {
	var patched atomic.Bool
	var puts, patches atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rules":
			w.Write([]byte(`{"rules":[{"type":"Match","payload":"","proxy":"DIRECT"}]}`))
		case "/proxies":
			w.Write([]byte(`{"proxies":{}}`))
		case "/configs":
			if r.Method == http.MethodPut {
				puts.Add(1)
				w.WriteHeader(204)
				return
			}
			if r.Method == http.MethodPatch {
				patches.Add(1)
				patched.Store(true)
				conn, _, err := w.(http.Hijacker).Hijack()
				if err == nil {
					conn.Close()
				}
				return
			}
			if patched.Load() {
				w.Write([]byte(`{"tun":{"enable":true,"route-exclude-address":[]}}`))
			} else {
				w.Write([]byte(`{"tun":{"enable":false,"route-exclude-address":[]}}`))
			}
		}
	}))
	defer server.Close()
	raw := []byte("rules: [\"MATCH,DIRECT\"]\ntun:\n  enable: true\n  route-exclude-address: []\n")
	err := applyFlClashRuntimeWithState(server.Client(), flClashController{baseURL: server.URL}, raw, t.TempDir()+"/state.json", "runtime.yaml", false)
	if err != nil {
		t.Fatal(err)
	}
	if puts.Load() != 1 || patches.Load() != 1 {
		t.Fatalf("PUT=%d PATCH=%d", puts.Load(), patches.Load())
	}
}
