package main

import "testing"

func TestProxyServersFromYAML(t *testing.T) {
	raw := []byte(`
proxies:
  - name: one
    type: http
    server: proxy.example.com
    port: 443
  - name: two
    type: socks5
    server: 8.8.8.8
    port: 1080
  - name: duplicate
    type: http
    server: proxy.example.com
    port: 8443
`)
	servers, err := proxyServersFromYAML(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 2 || servers[0] != "proxy.example.com" || servers[1] != "8.8.8.8" {
		t.Fatalf("servers=%v", servers)
	}
}
