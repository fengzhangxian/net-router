package app

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// ManagedDNSConfig describes an IPv4-answer publication barrier. Callbacks must
// respect cancellation: Close cancels and waits for all in-flight callbacks.
// Prepare must install protection for every supplied address before returning.
// Its TTL is the maximum address TTL across all response sections.
//
// FailureLog is optional. It is called once for every request that ends in
// SERVFAIL or an admission/shutdown rejection, with a short stage identifier
// and the underlying error (which may be nil for checks that only see an
// invalid packet). It must return quickly: it runs inline on the answering
// goroutine. A panic inside it is recovered and cannot interrupt the service.
type ManagedDNSConfig struct {
	Address       string
	Timeout       time.Duration
	MaxConcurrent int
	Exchange      func(context.Context, []byte) ([]byte, error)
	Prepare       func(context.Context, string, []netip.Addr, time.Duration) error
	FailureLog    func(stage string, err error)
}

var (
	errManagedDNSAdmission  = errors.New("managed DNS admission limit reached")
	errManagedDNSTimeout    = errors.New("managed DNS request deadline exceeded")
	errManagedDNSShutdown   = errors.New("managed DNS server shutting down")
	errManagedDNSRequest    = errors.New("malformed DNS request")
	errManagedDNSQuestion   = errors.New("unsupported DNS question")
	errManagedDNSRecordType = errors.New("unsupported DNS record type")
	errManagedDNSConfig     = errors.New("managed DNS callbacks unavailable")
	errManagedDNSAnswer     = errors.New("invalid DNS answer")
)

// ManagedDNSServer serves UDP and TCP on the same loopback port. Its admission
// limit covers UDP requests and TCP connections, including idle connections.
type ManagedDNSServer struct {
	config      ManagedDNSConfig
	ctx         context.Context
	cancel      context.CancelFunc
	udp         *net.UDPConn
	tcp         *net.TCPListener
	slots       chan struct{}
	mu          sync.Mutex
	connections map[net.Conn]struct{}
	wg          sync.WaitGroup
	closeOnce   sync.Once
}

func StartManagedDNSServer(config ManagedDNSConfig) (*ManagedDNSServer, error) {
	address, err := netip.ParseAddrPort(config.Address)
	if err != nil || !address.Addr().IsLoopback() {
		return nil, errors.New("managed DNS address must be a loopback IP:port")
	}
	if config.Timeout <= 0 || config.MaxConcurrent <= 0 || config.Exchange == nil || config.Prepare == nil {
		return nil, errors.New("managed DNS requires positive timeout/concurrency and both callbacks")
	}
	var tcp *net.TCPListener
	var udp *net.UDPConn
	if address.Port() == 0 {
		// On Windows with Hyper-V/WSL2, ephemeral TCP ports frequently fall inside
		// UDP excluded port ranges. Bind UDP :0 first so the OS picks a permitted
		// UDP port, then bind matching TCP with bounded retries.
		var lastErr error
		for attempt := 0; attempt < 16; attempt++ {
			u, uErr := net.ListenUDP("udp", net.UDPAddrFromAddrPort(address))
			if uErr != nil {
				return nil, fmt.Errorf("listen managed DNS UDP: %w", uErr)
			}
			t, tErr := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(u.LocalAddr().(*net.UDPAddr).AddrPort()))
			if tErr == nil {
				udp, tcp = u, t
				break
			}
			u.Close()
			lastErr = fmt.Errorf("listen managed DNS TCP: %w", tErr)
		}
		if tcp == nil {
			return nil, lastErr
		}
	} else {
		tcp, err = net.ListenTCP("tcp", net.TCPAddrFromAddrPort(address))
		if err != nil {
			return nil, fmt.Errorf("listen managed DNS TCP: %w", err)
		}
		udp, err = net.ListenUDP("udp", net.UDPAddrFromAddrPort(tcp.Addr().(*net.TCPAddr).AddrPort()))
		if err != nil {
			tcp.Close()
			return nil, fmt.Errorf("listen managed DNS UDP: %w", err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &ManagedDNSServer{config: config, ctx: ctx, cancel: cancel, udp: udp, tcp: tcp, slots: make(chan struct{}, config.MaxConcurrent), connections: make(map[net.Conn]struct{})}
	s.wg.Add(2)
	go s.serveUDP()
	go s.serveTCP()
	return s, nil
}

func (s *ManagedDNSServer) Addr() string { return s.tcp.Addr().String() }

// reportFailure forwards a failed stage to the optional observer. It is
// best-effort by design: a nil callback is silent, and a panicking callback is
// recovered so a diagnostics hook can never take the resolver down.
func (s *ManagedDNSServer) reportFailure(stage string, err error) {
	if s.config.FailureLog == nil {
		return
	}
	defer func() { _ = recover() }()
	s.config.FailureLog(stage, err)
}

func (s *ManagedDNSServer) Close() error {
	s.closeOnce.Do(func() {
		s.cancel()
		s.udp.Close()
		s.tcp.Close()
		s.mu.Lock()
		for connection := range s.connections {
			connection.Close()
		}
		s.mu.Unlock()
	})
	s.wg.Wait()
	return nil
}

func (s *ManagedDNSServer) serveUDP() {
	defer s.wg.Done()
	buffer := make([]byte, 65535)
	for {
		n, peer, err := s.udp.ReadFromUDP(buffer)
		if err != nil {
			return
		}
		request := append([]byte(nil), buffer[:n]...)
		select {
		case s.slots <- struct{}{}:
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				defer func() { <-s.slots }()
				response := s.answer(request)
				// Conservatively use the classic UDP limit, even with EDNS. A clean TC
				// reply contains no addresses and lets clients retry over TCP.
				if len(response) > 512 {
					response = managedDNSReply(request, dnsmessage.RCodeSuccess, true)
				}
				if s.ctx.Err() == nil && len(response) != 0 {
					_, _ = s.udp.WriteToUDP(response, peer)
				}
			}()
		default:
			s.reportFailure("admission", errManagedDNSAdmission)
			response := managedDNSReply(request, dnsmessage.RCodeServerFailure, false)
			if len(response) != 0 {
				_, _ = s.udp.WriteToUDP(response, peer)
			}
		}
	}
}

func (s *ManagedDNSServer) serveTCP() {
	defer s.wg.Done()
	for {
		connection, err := s.tcp.AcceptTCP()
		if err != nil {
			return
		}
		s.mu.Lock()
		if s.ctx.Err() != nil {
			s.mu.Unlock()
			connection.Close()
			s.reportFailure("shutdown", errManagedDNSShutdown)
			return
		}
		select {
		case s.slots <- struct{}{}:
			s.connections[connection] = struct{}{}
			s.wg.Add(1)
			s.mu.Unlock()
			go s.serveConnection(connection)
		default:
			s.mu.Unlock()
			connection.Close()
			s.reportFailure("admission", errManagedDNSAdmission)
		}
	}
}

func (s *ManagedDNSServer) serveConnection(connection net.Conn) {
	defer s.wg.Done()
	defer func() {
		connection.Close()
		s.mu.Lock()
		delete(s.connections, connection)
		s.mu.Unlock()
		<-s.slots
	}()
	var size [2]byte
	for {
		if err := connection.SetDeadline(time.Now().Add(s.config.Timeout)); err != nil {
			return
		}
		if _, err := io.ReadFull(connection, size[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(size[:]))
		if n < 12 {
			return
		}
		request := make([]byte, n)
		if _, err := io.ReadFull(connection, request); err != nil {
			return
		}
		response := s.answer(request)
		if s.ctx.Err() != nil || len(response) == 0 || len(response) > 65535 {
			return
		}
		// Give an expired request time to receive its fail-closed response.
		if err := connection.SetWriteDeadline(time.Now().Add(s.config.Timeout)); err != nil {
			return
		}
		frame := make([]byte, 2+len(response))
		binary.BigEndian.PutUint16(frame[:2], uint16(len(response)))
		copy(frame[2:], response)
		for len(frame) > 0 {
			n, err := connection.Write(frame)
			if err != nil || n == 0 {
				return
			}
			frame = frame[n:]
		}
	}
}

func (s *ManagedDNSServer) answer(raw []byte) []byte {
	fail := func(stage string, err error) []byte {
		s.reportFailure(stage, err)
		return managedDNSReply(raw, dnsmessage.RCodeServerFailure, false)
	}
	var request dnsmessage.Message
	if err := request.Unpack(raw); err != nil {
		return fail("request", err)
	}
	if request.Response || request.OpCode != 0 || len(request.Questions) != 1 || len(request.Answers) != 0 || len(request.Authorities) != 0 {
		return fail("request", errManagedDNSRequest)
	}
	question := request.Questions[0]
	if question.Class != dnsmessage.ClassINET {
		return fail("question", errManagedDNSQuestion)
	}
	if question.Type == dnsmessage.TypeAAAA {
		return managedDNSReply(raw, dnsmessage.RCodeSuccess, false)
	}
	if question.Type != dnsmessage.TypeA {
		return fail("rrtype", errManagedDNSRecordType)
	}
	if s.config.Exchange == nil || s.config.Prepare == nil {
		return fail("config", errManagedDNSConfig)
	}
	ctx, cancel := context.WithTimeout(s.ctx, s.config.Timeout)
	defer cancel()
	responseBytes, err := s.config.Exchange(ctx, raw)
	if err != nil {
		return fail("exchange", err)
	}
	if ctx.Err() != nil {
		return fail("timeout", errManagedDNSTimeout)
	}
	var response dnsmessage.Message
	if err = response.Unpack(responseBytes); err != nil {
		return fail("answer", err)
	}
	if !response.Response || response.OpCode != 0 || len(response.Questions) != 1 {
		return fail("answer", errManagedDNSAnswer)
	}
	actual := response.Questions[0]
	if !strings.EqualFold(actual.Name.String(), question.Name.String()) || actual.Type != question.Type || actual.Class != question.Class {
		return fail("question", errManagedDNSQuestion)
	}
	if response.Truncated {
		return managedDNSReply(raw, response.RCode, true)
	}
	response, err = managedDNSIPv4Response(response)
	if err != nil {
		return fail("answer", err)
	}
	addresses, ttl, err := managedDNSAddresses(response)
	if err != nil {
		return fail("answer", err)
	}
	if len(addresses) > 0 {
		name := strings.ToLower(strings.TrimSuffix(question.Name.String(), "."))
		if err = s.config.Prepare(ctx, name, addresses, ttl); err != nil {
			return fail("prepare", err)
		}
		if ctx.Err() != nil {
			return fail("timeout", errManagedDNSTimeout)
		}
	}
	if ctx.Err() != nil {
		return fail("timeout", errManagedDNSTimeout)
	}
	response.ID = request.ID
	response.Questions = request.Questions
	response.AuthenticData = false // the filtered response is not DNSSEC authenticated
	response.CheckingDisabled = false
	packed, err := response.Pack()
	if err != nil {
		return fail("answer", err)
	}
	return packed
}

// Build a response whose published addresses can all pass the IPv4 barrier.
// DNSSEC signatures and EDNS metadata no longer describe this filtered message.
func managedDNSIPv4Response(message dnsmessage.Message) (dnsmessage.Message, error) {
	answers := make([]dnsmessage.Resource, 0, len(message.Answers))
	aliases := make(map[string]string)
	terminal := make(map[string]bool)
	key := func(name dnsmessage.Name) string { return strings.ToLower(name.String()) }
	for _, resource := range message.Answers {
		switch resource.Header.Type {
		case dnsmessage.TypeA:
			terminal[key(resource.Header.Name)] = true
		case dnsmessage.TypeCNAME:
			body, ok := resource.Body.(*dnsmessage.CNAMEResource)
			if !ok {
				return message, errors.New("invalid CNAME resource")
			}
			owner, target := key(resource.Header.Name), key(body.CNAME)
			if previous, ok := aliases[owner]; ok && previous != target {
				return message, errors.New("ambiguous CNAME target")
			}
			aliases[owner] = target
		case dnsmessage.TypeSOA, dnsmessage.TypeNS:
		case dnsmessage.Type(43), dnsmessage.Type(46), dnsmessage.Type(47), dnsmessage.Type(48), dnsmessage.Type(50), dnsmessage.Type(51), dnsmessage.Type(59), dnsmessage.Type(60):
			continue // DS, RRSIG, NSEC, DNSKEY, NSEC3, NSEC3PARAM, CDS, CDNSKEY
		default:
			return message, errors.New("unsupported DNS answer resource")
		}
		answers = append(answers, resource)
	}
	// Never expose an alias that requires an unprepared follow-up lookup. Glue
	// or an unrelated A record cannot complete the answer's CNAME chain.
	for owner := range aliases {
		seen := make(map[string]bool)
		current := owner
		for {
			if seen[current] {
				return message, errors.New("cyclic CNAME answer")
			}
			seen[current] = true
			target, alias := aliases[current]
			if !alias {
				if !terminal[current] {
					return message, errors.New("CNAME answer has no terminal A record")
				}
				break
			}
			current = target
		}
	}
	filter := func(resources []dnsmessage.Resource) []dnsmessage.Resource {
		result := make([]dnsmessage.Resource, 0, len(resources))
		for _, resource := range resources {
			switch resource.Header.Type {
			case dnsmessage.TypeA, dnsmessage.TypeNS, dnsmessage.TypeSOA:
				result = append(result, resource)
			}
		}
		return result
	}
	message.Answers = answers
	message.Authorities = filter(message.Authorities)
	message.Additionals = filter(message.Additionals)
	message.AuthenticData = false
	message.CheckingDisabled = false
	return message, nil
}

// Inspect every section, including glue. An allowlist deliberately rejects
// AAAA, HTTPS/SVCB and unknown records rather than leaking unprepared addresses.
func managedDNSAddresses(message dnsmessage.Message) ([]netip.Addr, time.Duration, error) {
	seen := make(map[netip.Addr]bool)
	var addresses []netip.Addr
	var maxTTL uint32
	for sectionIndex, section := range [][]dnsmessage.Resource{message.Answers, message.Authorities, message.Additionals} {
		for _, resource := range section {
			if resource.Header.Type == dnsmessage.TypeOPT && sectionIndex == 2 {
				continue
			}
			if resource.Header.Class != dnsmessage.ClassINET {
				return nil, 0, errors.New("unexpected DNS resource class")
			}
			switch resource.Header.Type {
			case dnsmessage.TypeA:
				body, ok := resource.Body.(*dnsmessage.AResource)
				if !ok {
					return nil, 0, errors.New("invalid DNS A resource")
				}
				address := netip.AddrFrom4(body.A)
				if !address.IsGlobalUnicast() {
					return nil, 0, errors.New("unusable DNS address")
				}
				if !seen[address] {
					addresses = append(addresses, address)
					seen[address] = true
				}
				if resource.Header.TTL > maxTTL {
					maxTTL = resource.Header.TTL
				}
			case dnsmessage.TypeCNAME, dnsmessage.TypeNS, dnsmessage.TypeSOA:
				// These contain names, not addresses. Their follow-up queries must use
				// this same managed resolver if they fall within the protected namespace.
			default:
				return nil, 0, errors.New("unsupported DNS response resource")
			}
		}
	}
	return addresses, time.Duration(maxTTL) * time.Second, nil
}

func managedDNSReply(raw []byte, code dnsmessage.RCode, truncated bool) []byte {
	if len(raw) < 2 {
		return nil
	}
	response := dnsmessage.Message{Header: dnsmessage.Header{ID: binary.BigEndian.Uint16(raw[:2]), Response: true, RecursionAvailable: true, RCode: code, Truncated: truncated}}
	var request dnsmessage.Message
	if request.Unpack(raw) == nil {
		response.RecursionDesired = request.RecursionDesired
		if len(request.Questions) == 1 {
			response.Questions = request.Questions
		}
	}
	packed, err := response.Pack()
	if err != nil {
		return nil
	}
	return packed
}
