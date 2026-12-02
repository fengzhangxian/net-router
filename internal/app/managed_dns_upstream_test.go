package app

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func managedDNSQueryForTest(t *testing.T) ([]byte, []byte) {
	t.Helper()
	name, err := dnsmessage.NewName("child.private.example.")
	if err != nil {
		t.Fatal(err)
	}
	message := dnsmessage.Message{Header: dnsmessage.Header{ID: 73, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	query, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	message.Response = true
	message.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 30}, Body: &dnsmessage.AResource{A: [4]byte{10, 1, 2, 3}}}}
	response, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return query, response
}

func TestManagedDNSUDPTruncationRetriesTCP(t *testing.T) {
	query, answer := managedDNSQueryForTest(t)
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp", tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	errors := make(chan error, 2)
	go func() {
		buffer := make([]byte, 65535)
		_, address, err := udp.ReadFrom(buffer)
		if err != nil {
			errors <- err
			return
		}
		var message dnsmessage.Message
		_ = message.Unpack(query)
		message.Response = true
		message.Truncated = true
		truncated, err := message.Pack()
		if err == nil {
			_, err = udp.WriteTo(truncated, address)
		}
		errors <- err
	}()
	go func() {
		connection, err := tcp.Accept()
		if err != nil {
			errors <- err
			return
		}
		defer connection.Close()
		_ = connection.SetDeadline(time.Now().Add(3 * time.Second))
		var size [2]byte
		_, err = io.ReadFull(connection, size[:])
		if err != nil {
			errors <- err
			return
		}
		received := make([]byte, int(binary.BigEndian.Uint16(size[:])))
		_, err = io.ReadFull(connection, received)
		if err == nil && !bytes.Equal(query, received) {
			err = io.ErrUnexpectedEOF
		}
		if err == nil {
			binary.BigEndian.PutUint16(size[:], uint16(len(answer)))
			_, err = connection.Write(append(size[:], answer...))
		}
		errors <- err
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	response, err := exchangeManagedDNS(ctx, query, tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(response, answer) {
		t.Fatal("TCP response not returned")
	}
	for i := 0; i < 2; i++ {
		if err := <-errors; err != nil {
			t.Fatal(err)
		}
	}
}

func TestManagedDNSDoH(t *testing.T) {
	query, answer := managedDNSQueryForTest(t)
	for _, contentType := range []string{"application/dns-message", "text/html"} {
		t.Run(contentType, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/dns-message" || r.Header.Get("Accept") != "application/dns-message" || !bytes.Equal(body, query) {
					t.Error("incorrect DoH request")
				}
				w.Header().Set("Content-Type", contentType)
				_, _ = w.Write(answer)
			}))
			defer server.Close()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			response, err := exchangeManagedDNSHTTPClient(ctx, query, server.URL, server.Client())
			if contentType == "application/dns-message" {
				if err != nil || !bytes.Equal(response, answer) {
					t.Fatalf("response=%x err=%v", response, err)
				}
			} else if err == nil {
				t.Fatal("accepted non-DNS response")
			}
		})
	}
}

func TestManagedDNSSettingsValidation(t *testing.T) {
	if _, err := normalizeManagedDNSSettings(ManagedDNSSettings{}); err != nil {
		t.Fatal(err)
	}
	valid := ManagedDNSSettings{Enabled: true, ListenAddress: "127.0.0.1:5353", QueryTimeoutMilliseconds: 1000, MaxConcurrent: 4, MaxPublishedAddresses: 8}
	if _, err := normalizeManagedDNSSettings(valid); err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"", "127.0.0.1:0", "0.0.0.0:5353", "10.0.0.1:5353", "localhost:5353", "[::1]:5353", "[::ffff:127.0.0.1]:5353"} {
		invalid := valid
		invalid.ListenAddress = address
		if _, err := normalizeManagedDNSSettings(invalid); err == nil {
			t.Errorf("accepted address %q", address)
		}
	}
	for _, field := range []string{"timeout", "concurrency", "addresses"} {
		invalid := valid
		switch field {
		case "timeout":
			invalid.QueryTimeoutMilliseconds = 0
		case "concurrency":
			invalid.MaxConcurrent = 0
		case "addresses":
			invalid.MaxPublishedAddresses = 0
		}
		if _, err := normalizeManagedDNSSettings(invalid); err == nil {
			t.Errorf("accepted missing %s", field)
		}
	}
}

func TestManagedDNSCancelledExchange(t *testing.T) {
	query, _ := managedDNSQueryForTest(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := exchangeManagedDNS(ctx, query, "127.0.0.1:5353"); err == nil {
		t.Fatal("ignored cancellation")
	}
	for _, server := range []string{"", "dns.example", "127.0.0.1:0", "http://example/dns-query"} {
		if _, err := exchangeManagedDNS(context.Background(), query, server); err == nil {
			t.Errorf("accepted upstream %q", server)
		}
	}
}

func TestManagedDNSFakeAddressRanges(t *testing.T) {
	resetManagedDNSFakeIPRanges()
	if !managedDNSIsFakeAddress(netip.MustParseAddr("198.18.7.9")) {
		t.Fatal("built-in fake range must always apply")
	}
	if managedDNSIsFakeAddress(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("public address reported as fake")
	}
	setManagedDNSFakeIPRanges([]string{"10.99.0.0/16", "0.0.0.0/0", "not-a-prefix", "fd00::/8"})
	if !managedDNSIsFakeAddress(netip.MustParseAddr("10.99.5.5")) {
		t.Fatal("configured fake range not honoured")
	}
	if managedDNSIsFakeAddress(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("/0 fake range must be rejected")
	}
	if !managedDNSIsFakeAddress(netip.MustParseAddr("198.18.0.4")) {
		t.Fatal("built-in range dropped when custom ranges are set")
	}
	resetManagedDNSFakeIPRanges()
}

func TestManagedDoHPublicIPMapsKnownResolvers(t *testing.T) {
	ip, ok := managedDoHPublicIP("dns.alidns.com")
	if !ok || (ip.String() != "223.5.5.5" && ip.String() != "223.6.6.6") {
		t.Fatalf("dns.alidns.com -> %v %v", ip, ok)
	}
	if _, ok = managedDoHPublicIP("unknown.example.test"); ok {
		t.Fatal("unknown host mapped to a public resolver")
	}
}

func resetManagedDNSFakeIPRanges() { managedDNSFakeIPRanges.Store(nil) }
