package app

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func managedTestQuery(t *testing.T, kind dnsmessage.Type) []byte {
	t.Helper()
	message := dnsmessage.Message{Header: dnsmessage.Header{ID: 1234, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("Service.Example."), Type: kind, Class: dnsmessage.ClassINET}}}
	raw, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func managedTestA(name string, address [4]byte, ttl uint32) dnsmessage.Resource {
	return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: ttl}, Body: &dnsmessage.AResource{A: address}}
}

func managedTestResponse(request []byte, extra []dnsmessage.Resource) ([]byte, error) {
	var message dnsmessage.Message
	if err := message.Unpack(request); err != nil {
		return nil, err
	}
	message.Response = true
	message.Answers = []dnsmessage.Resource{managedTestA("Service.Example.", [4]byte{192, 0, 2, 10}, 30)}
	message.Additionals = extra
	return message.Pack()
}

func managedTestConfig() ManagedDNSConfig {
	return ManagedDNSConfig{Address: "127.0.0.1:0", Timeout: time.Second, MaxConcurrent: 8,
		Exchange: func(_ context.Context, raw []byte) ([]byte, error) { return managedTestResponse(raw, nil) },
		Prepare:  func(context.Context, string, []netip.Addr, time.Duration) error { return nil }}
}

func managedTestStart(t *testing.T, config ManagedDNSConfig) *ManagedDNSServer {
	t.Helper()
	// ":0" makes the TCP bind pick an ephemeral port that the UDP bind then
	// asks for again; that port can already serve UDP elsewhere (SSDP owns
	// 1900 in this range), so retry the pair a few times before failing.
	var server *ManagedDNSServer
	var err error
	for attempt := 0; attempt < 10; attempt++ {
		if server, err = StartManagedDNSServer(config); err == nil {
			break
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	return server
}

func managedTestUDP(t *testing.T, server *ManagedDNSServer) net.Conn {
	t.Helper()
	connection, err := net.Dial("udp", server.Addr())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { connection.Close() })
	return connection
}

func managedTestRead(t *testing.T, connection net.Conn) dnsmessage.Message {
	t.Helper()
	connection.SetReadDeadline(time.Now().Add(2 * time.Second))
	buffer := make([]byte, 65535)
	n, err := connection.Read(buffer)
	if err != nil {
		t.Fatal(err)
	}
	var message dnsmessage.Message
	if err := message.Unpack(buffer[:n]); err != nil {
		t.Fatal(err)
	}
	return message
}

func TestManagedDNSFiltersIPv6AndDNSSECMetadata(t *testing.T) {
	config := managedTestConfig()
	var prepared bool
	config.Exchange = func(_ context.Context, raw []byte) ([]byte, error) {
		var message dnsmessage.Message
		if err := message.Unpack(raw); err != nil {
			return nil, err
		}
		message.Response = true
		message.AuthenticData = true
		message.CheckingDisabled = true
		message.Answers = []dnsmessage.Resource{managedTestA("Service.Example.", [4]byte{10, 1, 2, 3}, 30),
			{Header: dnsmessage.ResourceHeader{Name: message.Questions[0].Name, Type: dnsmessage.Type(46), Class: dnsmessage.ClassINET}, Body: &dnsmessage.UnknownResource{Type: dnsmessage.Type(46), Data: []byte{1, 2}}}}
		message.Authorities = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("example."), Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET}, Body: &dnsmessage.SOAResource{NS: dnsmessage.MustNewName("ns.example."), MBox: dnsmessage.MustNewName("hostmaster.example."), MinTTL: 60}}}
		message.Additionals = []dnsmessage.Resource{
			{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("ns.example."), Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AAAAResource{AAAA: [16]byte{0x20, 1}}},
			{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("ns.example."), Type: dnsmessage.Type(65), Class: dnsmessage.ClassINET}, Body: &dnsmessage.UnknownResource{Type: dnsmessage.Type(65), Data: []byte{0, 1, 0}}},
			{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Type: dnsmessage.TypeOPT, Class: dnsmessage.Class(1232), TTL: 0x8000}, Body: &dnsmessage.OPTResource{}},
		}
		return message.Pack()
	}
	config.Prepare = func(_ context.Context, _ string, addresses []netip.Addr, ttl time.Duration) error {
		prepared = true
		if len(addresses) != 1 || addresses[0].String() != "10.1.2.3" || ttl != 30*time.Second {
			t.Errorf("unexpected publication: %v %v", addresses, ttl)
		}
		return nil
	}
	server := managedTestStart(t, config)
	var response dnsmessage.Message
	if err := response.Unpack(server.answer(managedTestQuery(t, dnsmessage.TypeA))); err != nil {
		t.Fatal(err)
	}
	if !prepared || response.RCode != dnsmessage.RCodeSuccess || len(response.Answers) != 1 || len(response.Authorities) != 1 || len(response.Additionals) != 0 || response.AuthenticData || response.CheckingDisabled {
		t.Fatalf("unexpected filtered response: %+v, prepared=%v", response, prepared)
	}
}

func TestManagedDNSIncompleteCNAMEFailsClosed(t *testing.T) {
	for _, mode := range []string{"only", "unrelated-A", "glue-A", "cycle"} {
		t.Run(mode, func(t *testing.T) {
			config := managedTestConfig()
			config.Exchange = func(_ context.Context, raw []byte) ([]byte, error) {
				var message dnsmessage.Message
				if err := message.Unpack(raw); err != nil {
					return nil, err
				}
				message.Response = true
				message.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: message.Questions[0].Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET}, Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("external.example.")}}}
				switch mode {
				case "unrelated-A":
					message.Answers = append(message.Answers, managedTestA("unrelated.example.", [4]byte{10, 1, 2, 3}, 30))
				case "glue-A":
					message.Additionals = []dnsmessage.Resource{managedTestA("external.example.", [4]byte{10, 1, 2, 3}, 30)}
				case "cycle":
					message.Answers = append(message.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("external.example."), Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET}, Body: &dnsmessage.CNAMEResource{CNAME: message.Questions[0].Name}})
				}
				return message.Pack()
			}
			config.Prepare = func(context.Context, string, []netip.Addr, time.Duration) error {
				t.Error("incomplete alias reached Prepare")
				return nil
			}
			server := managedTestStart(t, config)
			var response dnsmessage.Message
			if err := response.Unpack(server.answer(managedTestQuery(t, dnsmessage.TypeA))); err != nil {
				t.Fatal(err)
			}
			if response.RCode != dnsmessage.RCodeServerFailure || len(response.Answers)+len(response.Authorities)+len(response.Additionals) != 0 {
				t.Fatalf("alias leaked: %+v", response)
			}
		})
	}
}

func TestManagedDNSPublicationWaitsForPrepare(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	config := managedTestConfig()
	config.Prepare = func(ctx context.Context, name string, addresses []netip.Addr, ttl time.Duration) error {
		if name != "service.example" || len(addresses) != 1 || addresses[0].String() != "192.0.2.10" || ttl != 30*time.Second {
			return errors.New("unexpected publication")
		}
		close(entered)
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	server := managedTestStart(t, config)
	connection := managedTestUDP(t, server)
	connection.Write(managedTestQuery(t, dnsmessage.TypeA))
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("prepare not entered")
	}
	connection.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := connection.Read(make([]byte, 512)); err == nil {
		t.Fatal("DNS answered before protection was ready")
	}
	close(release)
	response := managedTestRead(t, connection)
	if response.ID != 1234 || response.RCode != dnsmessage.RCodeSuccess || len(response.Answers) != 1 {
		t.Fatalf("unexpected response: %+v", response)
	}
}

func TestManagedDNSPrepareFailureAndDeadline(t *testing.T) {
	for _, mode := range []string{"failure", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			config := managedTestConfig()
			config.Timeout = 60 * time.Millisecond
			config.Prepare = func(ctx context.Context, _ string, _ []netip.Addr, _ time.Duration) error {
				if mode == "deadline" {
					<-ctx.Done()
					return nil
				}
				return errors.New("route installation failed")
			}
			server := managedTestStart(t, config)
			connection := managedTestUDP(t, server)
			connection.Write(managedTestQuery(t, dnsmessage.TypeA))
			response := managedTestRead(t, connection)
			if response.ID != 1234 || response.RCode != dnsmessage.RCodeServerFailure || len(response.Answers)+len(response.Authorities)+len(response.Additionals) != 0 {
				t.Fatalf("failure leaked answer: %+v", response)
			}
		})
	}
}

func TestManagedDNSCNAMEAndAdditionalArePrepared(t *testing.T) {
	config := managedTestConfig()
	var got []netip.Addr
	var ttl time.Duration
	config.Exchange = func(_ context.Context, raw []byte) ([]byte, error) {
		var message dnsmessage.Message
		message.Unpack(raw)
		message.Response = true
		message.Answers = []dnsmessage.Resource{
			{Header: dnsmessage.ResourceHeader{Name: message.Questions[0].Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 20}, Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("edge.example.")}},
			managedTestA("edge.example.", [4]byte{192, 0, 2, 20}, 40),
		}
		message.Additionals = []dnsmessage.Resource{managedTestA("ns.example.", [4]byte{192, 0, 2, 30}, 90)}
		return message.Pack()
	}
	config.Prepare = func(_ context.Context, _ string, addresses []netip.Addr, duration time.Duration) error {
		got = addresses
		ttl = duration
		return nil
	}
	server := managedTestStart(t, config)
	// Direct invocation keeps the observations synchronous for the race detector.
	var response dnsmessage.Message
	response.Unpack(server.answer(managedTestQuery(t, dnsmessage.TypeA)))
	if response.RCode != dnsmessage.RCodeSuccess || len(got) != 2 || got[0].String() != "192.0.2.20" || got[1].String() != "192.0.2.30" || ttl != 90*time.Second {
		t.Fatalf("incomplete protection: %v %v %+v", got, ttl, response)
	}
}

func TestManagedDNSIPv6AndUnknownRecordsFailClosed(t *testing.T) {
	for _, kind := range []dnsmessage.Type{dnsmessage.TypeAAAA, dnsmessage.Type(65)} {
		t.Run(kind.String(), func(t *testing.T) {
			config := managedTestConfig()
			config.Exchange = func(_ context.Context, raw []byte) ([]byte, error) {
				resource := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("edge.example."), Type: kind, Class: dnsmessage.ClassINET, TTL: 60}}
				if kind == dnsmessage.TypeAAAA {
					resource.Body = &dnsmessage.AAAAResource{AAAA: [16]byte{0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}}
				} else {
					resource.Body = &dnsmessage.UnknownResource{Type: kind, Data: []byte{0, 1, 0}}
				}
				var message dnsmessage.Message
				if err := message.Unpack(raw); err != nil {
					return nil, err
				}
				message.Response = true
				message.Answers = []dnsmessage.Resource{resource}
				return message.Pack()
			}
			config.Prepare = func(context.Context, string, []netip.Addr, time.Duration) error {
				t.Error("unsafe response reached prepare")
				return nil
			}
			server := managedTestStart(t, config)
			var response dnsmessage.Message
			response.Unpack(server.answer(managedTestQuery(t, dnsmessage.TypeA)))
			if response.RCode != dnsmessage.RCodeServerFailure || len(response.Answers) != 0 {
				t.Fatalf("unsafe answer: %+v", response)
			}
		})
	}
	config := managedTestConfig()
	config.Exchange = func(context.Context, []byte) ([]byte, error) { t.Error("AAAA forwarded"); return nil, nil }
	server := managedTestStart(t, config)
	var response dnsmessage.Message
	response.Unpack(server.answer(managedTestQuery(t, dnsmessage.TypeAAAA)))
	if response.RCode != dnsmessage.RCodeSuccess || len(response.Answers) != 0 {
		t.Fatalf("AAAA not NODATA: %+v", response)
	}
}

func TestManagedDNSTCPFramingAndUDPTruncation(t *testing.T) {
	config := managedTestConfig()
	config.Exchange = func(_ context.Context, raw []byte) ([]byte, error) {
		var message dnsmessage.Message
		message.Unpack(raw)
		message.Response = true
		for i := 1; i <= 40; i++ {
			message.Answers = append(message.Answers, managedTestA("Service.Example.", [4]byte{192, 0, 2, byte(i)}, 30))
		}
		return message.Pack()
	}
	server := managedTestStart(t, config)
	query := managedTestQuery(t, dnsmessage.TypeA)
	udp := managedTestUDP(t, server)
	udp.Write(query)
	response := managedTestRead(t, udp)
	if !response.Truncated || len(response.Answers) != 0 {
		t.Fatalf("unsafe UDP truncation: %+v", response)
	}
	tcp, err := net.Dial("tcp", server.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	tcp.SetDeadline(time.Now().Add(2 * time.Second))
	for i := 0; i < 2; i++ {
		frame := make([]byte, 2+len(query))
		binary.BigEndian.PutUint16(frame, uint16(len(query)))
		copy(frame[2:], query)
		// Fragment the length prefix to exercise ReadFull rather than packet assumptions.
		tcp.Write(frame[:1])
		tcp.Write(frame[1:])
		var length [2]byte
		if _, err = io.ReadFull(tcp, length[:]); err != nil {
			t.Fatal(err)
		}
		payload := make([]byte, int(binary.BigEndian.Uint16(length[:])))
		if _, err = io.ReadFull(tcp, payload); err != nil {
			t.Fatal(err)
		}
		if err = response.Unpack(payload); err != nil {
			t.Fatal(err)
		}
		if response.Truncated || response.ID != 1234 || len(response.Answers) != 40 {
			t.Fatalf("bad TCP response: %+v", response)
		}
	}
}

func TestManagedDNSConcurrencyAndShutdown(t *testing.T) {
	config := managedTestConfig()
	config.MaxConcurrent = 2
	entered := make(chan struct{}, 2)
	var active atomic.Int32
	config.Prepare = func(ctx context.Context, _ string, _ []netip.Addr, _ time.Duration) error {
		active.Add(1)
		defer active.Add(-1)
		entered <- struct{}{}
		<-ctx.Done()
		return ctx.Err()
	}
	server := managedTestStart(t, config)
	query := managedTestQuery(t, dnsmessage.TypeA)
	for i := 0; i < 2; i++ {
		connection := managedTestUDP(t, server)
		connection.Write(query)
	}
	for i := 0; i < 2; i++ {
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("requests did not run concurrently")
		}
	}
	excess := managedTestUDP(t, server)
	excess.Write(query)
	if response := managedTestRead(t, excess); response.RCode != dnsmessage.RCodeServerFailure {
		t.Fatal("admission limit not enforced")
	}
	done := make(chan struct{})
	go func() { server.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Close failed to cancel workers")
	}
	if active.Load() != 0 {
		t.Fatal("workers survived Close")
	}
}

func TestManagedDNSCloseIdleTCPAndValidation(t *testing.T) {
	config := managedTestConfig()
	server := managedTestStart(t, config)
	connection, err := net.Dial("tcp", server.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	var workers sync.WaitGroup
	for i := 0; i < 3; i++ {
		workers.Add(1)
		go func() { defer workers.Done(); server.Close() }()
	}
	done := make(chan struct{})
	go func() { workers.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("concurrent close hung")
	}
	for _, mutate := range []func(*ManagedDNSConfig){
		func(c *ManagedDNSConfig) { c.Address = "0.0.0.0:0" },
		func(c *ManagedDNSConfig) { c.Timeout = 0 },
		func(c *ManagedDNSConfig) { c.MaxConcurrent = 0 },
		func(c *ManagedDNSConfig) { c.Exchange = nil },
		func(c *ManagedDNSConfig) { c.Prepare = nil },
	} {
		candidate := managedTestConfig()
		mutate(&candidate)
		if unexpected, err := StartManagedDNSServer(candidate); err == nil {
			unexpected.Close()
			t.Fatal("invalid config accepted")
		}
	}
}

func TestManagedDNSFailureLogReportsEveryStage(t *testing.T) {
	validQuery := managedTestQuery(t, dnsmessage.TypeA)
	queryWith := func(mutate func(*dnsmessage.Message)) []byte {
		var message dnsmessage.Message
		if err := message.Unpack(validQuery); err != nil {
			t.Fatal(err)
		}
		mutate(&message)
		raw, err := message.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	exchangeFrom := func(transform func(dnsmessage.Message) (dnsmessage.Message, error)) func(context.Context, []byte) ([]byte, error) {
		return func(_ context.Context, raw []byte) ([]byte, error) {
			var message dnsmessage.Message
			if err := message.Unpack(raw); err != nil {
				return nil, err
			}
			message, err := transform(message)
			if err != nil {
				return nil, err
			}
			return message.Pack()
		}
	}
	cases := []struct {
		mode    string
		want    string
		query   []byte
		prepare func(context.Context, string, []netip.Addr, time.Duration) error
		adjust  func(*ManagedDNSConfig)
		// afterStart mutates the started server for states StartManagedDNSServer rejects.
		afterStart func(*ManagedDNSServer)
	}{
		{mode: "request-bytes", want: "request", query: []byte{1, 2, 3}},
		{mode: "request-header", want: "request", query: queryWith(func(message *dnsmessage.Message) { message.Response = true })},
		{mode: "question-class", want: "question", query: queryWith(func(message *dnsmessage.Message) { message.Questions[0].Class = dnsmessage.ClassCHAOS })},
		{mode: "rrtype", want: "rrtype", query: managedTestQuery(t, dnsmessage.TypeMX)},
		{mode: "config", want: "config", query: validQuery, afterStart: func(server *ManagedDNSServer) { server.config.Exchange = nil }},
		{mode: "exchange", want: "exchange", query: validQuery, adjust: func(config *ManagedDNSConfig) {
			config.Exchange = func(context.Context, []byte) ([]byte, error) { return nil, errors.New("upstream unavailable") }
		}},
		{mode: "exchange-timeout", want: "timeout", query: validQuery, adjust: func(config *ManagedDNSConfig) {
			config.Timeout = 40 * time.Millisecond
			config.Exchange = func(ctx context.Context, _ []byte) ([]byte, error) {
				<-ctx.Done()
				return nil, nil
			}
		}},
		{mode: "answer-bytes", want: "answer", query: validQuery, adjust: func(config *ManagedDNSConfig) {
			config.Exchange = func(context.Context, []byte) ([]byte, error) { return []byte{1, 2, 3}, nil }
		}},
		{mode: "answer-header", want: "answer", query: validQuery, adjust: func(config *ManagedDNSConfig) {
			config.Exchange = exchangeFrom(func(message dnsmessage.Message) (dnsmessage.Message, error) { return message, nil })
		}},
		{mode: "answer-question", want: "question", query: validQuery, adjust: func(config *ManagedDNSConfig) {
			config.Exchange = exchangeFrom(func(message dnsmessage.Message) (dnsmessage.Message, error) {
				message.Response = true
				message.Questions[0].Name = dnsmessage.MustNewName("other.example.")
				return message, nil
			})
		}},
		{mode: "answer-filter", want: "answer", query: validQuery, adjust: func(config *ManagedDNSConfig) {
			config.Exchange = exchangeFrom(func(message dnsmessage.Message) (dnsmessage.Message, error) {
				message.Response = true
				message.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: message.Questions[0].Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}, Body: &dnsmessage.TXTResource{TXT: []string{"text"}}}}
				return message, nil
			})
		}},
		{mode: "prepare", want: "prepare", query: validQuery, prepare: func(context.Context, string, []netip.Addr, time.Duration) error {
			return errors.New("route installation failed")
		}},
		{mode: "prepare-timeout", want: "timeout", query: validQuery, adjust: func(config *ManagedDNSConfig) { config.Timeout = 40 * time.Millisecond }, prepare: func(ctx context.Context, _ string, _ []netip.Addr, _ time.Duration) error {
			<-ctx.Done()
			return nil
		}},
	}
	for _, test := range cases {
		t.Run(test.mode, func(t *testing.T) {
			recorder := &managedDNSFailureRecorder{}
			config := managedTestConfig()
			config.FailureLog = recorder.log
			if test.adjust != nil {
				test.adjust(&config)
			}
			if test.prepare != nil {
				config.Prepare = test.prepare
			}
			server := managedTestStart(t, config)
			if test.afterStart != nil {
				test.afterStart(server)
			}
			response := server.answer(test.query)
			var message dnsmessage.Message
			if err := message.Unpack(response); err != nil {
				t.Fatalf("failure reply did not parse: %v", err)
			}
			if message.RCode != dnsmessage.RCodeServerFailure {
				t.Fatalf("expected SERVFAIL, got %v", message.RCode)
			}
			stages, errs := recorder.snapshot()
			if len(stages) != 1 || stages[0] != test.want {
				t.Fatalf("expected exactly stage %q, got %v (%v)", test.want, stages, errs)
			}
			if errs[0] == nil {
				t.Fatalf("stage %q was reported without an error", test.want)
			}
		})
	}
}

func TestManagedDNSFailureLogPanicKeepsServing(t *testing.T) {
	config := managedTestConfig()
	config.Exchange = func(_ context.Context, raw []byte) ([]byte, error) {
		var message dnsmessage.Message
		if err := message.Unpack(raw); err != nil {
			return nil, err
		}
		if message.Questions[0].Type != dnsmessage.TypeA {
			return nil, errors.New("unsupported")
		}
		return managedTestResponse(raw, nil)
	}
	config.FailureLog = func(string, error) { panic("diagnostics hook exploded") }
	server := managedTestStart(t, config)
	connection := managedTestUDP(t, server)
	connection.Write(managedTestQuery(t, dnsmessage.TypeMX))
	if response := managedTestRead(t, connection); response.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("panicking hook changed the reply: %+v", response)
	}
	// The failed request must not have stopped the goroutine serving UDP.
	connection.Write(managedTestQuery(t, dnsmessage.TypeA))
	if response := managedTestRead(t, connection); response.RCode != dnsmessage.RCodeSuccess || len(response.Answers) != 1 {
		t.Fatalf("service did not survive a panicking hook: %+v", response)
	}
}

func TestManagedDNSFailureLogSilentOnSuccess(t *testing.T) {
	recorder := &managedDNSFailureRecorder{}
	config := managedTestConfig()
	config.FailureLog = recorder.log
	server := managedTestStart(t, config)
	var response dnsmessage.Message
	if err := response.Unpack(server.answer(managedTestQuery(t, dnsmessage.TypeA))); err != nil {
		t.Fatal(err)
	}
	if response.RCode != dnsmessage.RCodeSuccess || len(response.Answers) != 1 {
		t.Fatalf("unexpected success response: %+v", response)
	}
	if stages, _ := recorder.snapshot(); len(stages) != 0 {
		t.Fatalf("success reported failures: %v", stages)
	}
}

func TestManagedDNSFailureLogAdmissionAndShutdown(t *testing.T) {
	t.Run("admission", func(t *testing.T) {
		recorder := &managedDNSFailureRecorder{}
		entered := make(chan struct{})
		config := managedTestConfig()
		config.MaxConcurrent = 1
		config.FailureLog = recorder.log
		config.Prepare = func(ctx context.Context, _ string, _ []netip.Addr, _ time.Duration) error {
			close(entered)
			<-ctx.Done()
			return ctx.Err()
		}
		server := managedTestStart(t, config)
		busy := managedTestUDP(t, server)
		busy.Write(managedTestQuery(t, dnsmessage.TypeA))
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("occupying request never entered Prepare")
		}
		over := managedTestUDP(t, server)
		over.Write(managedTestQuery(t, dnsmessage.TypeA))
		if response := managedTestRead(t, over); response.RCode != dnsmessage.RCodeServerFailure {
			t.Fatalf("admission limit not enforced: %+v", response)
		}
		stages, _ := recorder.snapshot()
		if len(stages) != 1 || stages[0] != "admission" {
			t.Fatalf("expected admission stage, got %v", stages)
		}
	})
	t.Run("shutdown", func(t *testing.T) {
		recorder := &managedDNSFailureRecorder{}
		config := managedTestConfig()
		config.FailureLog = recorder.log
		server := managedTestStart(t, config)
		server.cancel()
		connection, err := net.Dial("tcp", server.Addr())
		if err != nil {
			t.Fatal(err)
		}
		connection.Close()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if stages, _ := recorder.snapshot(); len(stages) > 0 {
				if len(stages) != 1 || stages[0] != "shutdown" {
					t.Fatalf("expected shutdown stage, got %v", stages)
				}
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatal("shutdown stage was not reported")
	})
}

type managedDNSFailureRecorder struct {
	mu     sync.Mutex
	stages []string
	errs   []error
}

func (r *managedDNSFailureRecorder) log(stage string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stages = append(r.stages, stage)
	r.errs = append(r.errs, err)
}

func (r *managedDNSFailureRecorder) snapshot() ([]string, []error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.stages...), append([]error(nil), r.errs...)
}

func TestManagedDNSRejectsMalformedAndMismatchedUpstream(t *testing.T) {
	for _, mode := range []string{"exchange-error", "malformed", "question", "truncated"} {
		t.Run(mode, func(t *testing.T) {
			config := managedTestConfig()
			config.Exchange = func(_ context.Context, raw []byte) ([]byte, error) {
				if mode == "exchange-error" {
					return nil, errors.New("upstream unavailable")
				}
				if mode == "malformed" {
					return []byte{1, 2, 3}, nil
				}
				packed, err := managedTestResponse(raw, nil)
				if err != nil {
					return nil, err
				}
				var response dnsmessage.Message
				response.Unpack(packed)
				if mode == "question" {
					response.Questions[0].Name = dnsmessage.MustNewName("other.example.")
				}
				if mode == "truncated" {
					response.Truncated = true
				}
				return response.Pack()
			}
			config.Prepare = func(context.Context, string, []netip.Addr, time.Duration) error {
				t.Error("untrusted upstream reached prepare")
				return nil
			}
			server := managedTestStart(t, config)
			var response dnsmessage.Message
			response.Unpack(server.answer(managedTestQuery(t, dnsmessage.TypeA)))
			if response.ID != 1234 || len(response.Answers)+len(response.Authorities)+len(response.Additionals) != 0 {
				t.Fatalf("unsafe response: %+v", response)
			}
			if mode == "truncated" {
				if !response.Truncated {
					t.Fatal("TC was lost")
				}
			} else if response.RCode != dnsmessage.RCodeServerFailure {
				t.Fatal("upstream error did not fail closed")
			}
		})
	}
}
