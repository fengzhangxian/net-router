package app

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type ManagedDNSSettings struct {
	Enabled                  bool
	ListenAddress            string
	QueryTimeoutMilliseconds int
	MaxConcurrent            int
	MaxPublishedAddresses    int
}

func normalizeManagedDNSSettings(settings ManagedDNSSettings) (ManagedDNSSettings, error) {
	settings.ListenAddress = strings.TrimSpace(settings.ListenAddress)
	if !settings.Enabled {
		return settings, nil
	}
	address, err := netip.ParseAddrPort(settings.ListenAddress)
	if err != nil || !address.Addr().Is4() || !address.Addr().IsLoopback() || address.Port() == 0 {
		return settings, errors.New("managed DNS requires an IPv4 loopback IP and a fixed nonzero port")
	}
	if settings.QueryTimeoutMilliseconds <= 0 || int64(settings.QueryTimeoutMilliseconds) > int64((1<<63-1)/time.Millisecond) || settings.MaxConcurrent <= 0 || settings.MaxPublishedAddresses <= 0 {
		return settings, errors.New("managed DNS timeout, concurrency and published address limit must be positive")
	}
	settings.ListenAddress = address.String()
	return settings, nil
}

// exchangeManagedDNS uses the caller's deadline and the explicitly selected
// upstream. Loopback upstreams are permitted; the caller must exclude its own
// listener to prevent recursion. No system proxy or public DNS substitution is used.
func exchangeManagedDNS(ctx context.Context, wire []byte, server string) ([]byte, error) {
	var query dnsmessage.Message
	if err := query.Unpack(wire); err != nil || query.Response || len(query.Questions) == 0 {
		return nil, errors.New("invalid DNS query")
	}
	server = strings.TrimSpace(server)
	var response []byte
	var err error
	if strings.HasPrefix(server, "https://") {
		response, err = exchangeManagedDNSHTTPS(ctx, wire, server)
	} else {
		address, parseErr := managedDNSUpstreamAddress(server)
		if parseErr != nil {
			return nil, parseErr
		}
		response, err = exchangeManagedDNSConn(ctx, wire, address, "udp")
		if err == nil {
			var parser dnsmessage.Parser
			header, parseErr := parser.Start(response)
			if parseErr != nil {
				return nil, parseErr
			}
			if header.ID != query.ID || !header.Response {
				return nil, errors.New("DNS response does not match query")
			}
			if header.Truncated {
				response, err = exchangeManagedDNSConn(ctx, wire, address, "tcp")
			}
		}
	}
	if err != nil {
		return nil, err
	}
	var reply dnsmessage.Message
	if err = reply.Unpack(response); err != nil {
		return nil, err
	}
	if !reply.Response || reply.ID != query.ID || reply.OpCode != query.OpCode || reply.Truncated || len(reply.Questions) != len(query.Questions) {
		return nil, errors.New("DNS response does not match query or is truncated")
	}
	for i, q := range query.Questions {
		r := reply.Questions[i]
		if !strings.EqualFold(q.Name.String(), r.Name.String()) || q.Type != r.Type || q.Class != r.Class {
			return nil, errors.New("DNS response question does not match query")
		}
	}
	return response, nil
}

func managedDNSUpstreamAddress(server string) (string, error) {
	if ip, err := netip.ParseAddr(server); err == nil {
		return net.JoinHostPort(ip.String(), "53"), nil
	}
	host, port, err := net.SplitHostPort(server)
	if err != nil {
		return "", errors.New("DNS upstream must be an IP, IP:port or HTTPS URL")
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return "", errors.New("DNS upstream requires an IP address")
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return "", errors.New("DNS upstream requires a nonzero port")
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(int(n))), nil
}

func exchangeManagedDNSConn(ctx context.Context, wire []byte, address, network string) ([]byte, error) {
	if len(wire) > 65535 {
		return nil, errors.New("DNS query exceeds wire size limit")
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		if err = conn.SetDeadline(deadline); err != nil {
			return nil, err
		}
	}
	if network == "tcp" {
		framed := make([]byte, len(wire)+2)
		binary.BigEndian.PutUint16(framed, uint16(len(wire)))
		copy(framed[2:], wire)
		if _, err = io.Copy(conn, bytes.NewReader(framed)); err != nil {
			return nil, err
		}
		var size [2]byte
		if _, err = io.ReadFull(conn, size[:]); err != nil {
			return nil, err
		}
		response := make([]byte, int(binary.BigEndian.Uint16(size[:])))
		_, err = io.ReadFull(conn, response)
		return response, err
	}
	if _, err = conn.Write(wire); err != nil {
		return nil, err
	}
	response := make([]byte, 65535)
	n, err := conn.Read(response)
	return response[:n], err
}

var managedDoHTransport = &http.Transport{
	Proxy:                 nil,
	DialContext:           managedDoHDialContext,
	MaxIdleConns:          16,
	MaxIdleConnsPerHost:   4,
	IdleConnTimeout:       60 * time.Second,
	TLSHandshakeTimeout:   10 * time.Second,
	ExpectContinueTimeout: time.Second,
}

var managedDoHClient = &http.Client{
	Transport: managedDoHTransport,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("DNS-over-HTTPS redirects are not allowed")
	},
}

// resetManagedDoHConnections evicts idle TCP/TLS sockets so a line switch or
// outage recovery does not keep reusing dead connections bound to the old NIC.
func resetManagedDoHConnections() {
	managedDoHTransport.CloseIdleConnections()
}

func exchangeManagedDNSHTTPS(ctx context.Context, wire []byte, server string) ([]byte, error) {
	endpoint, err := url.Parse(server)
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.Fragment != "" {
		return nil, errors.New("invalid DNS-over-HTTPS URL")
	}
	return exchangeManagedDNSHTTPClient(ctx, wire, server, managedDoHClient)
}

// managedDNSFakeIPRanges holds the ranges a DNS answer must never be dialed
// from. Under TUN capture the system resolver answers from the kernel's
// fake-IP pool, and connecting to such an address goes back through the tunnel
// (where TLS can be answered by an unrelated origin) instead of the resolver.
var managedDNSFakeIPRanges atomic.Pointer[[]netip.Prefix]

// setManagedDNSFakeIPRanges records the fake-IP ranges of the active settings.
// Invalid entries (including /0) are skipped: the built-in 198.18.0.0/15 stays
// in force regardless, so a bad setting cannot make the guard permissive.
func setManagedDNSFakeIPRanges(ranges []string) {
	prefixes := append([]netip.Prefix(nil), builtinFakeIPRanges...)
	seen := make(map[netip.Prefix]bool, len(prefixes))
	for _, p := range prefixes {
		seen[p] = true
	}
	for _, raw := range ranges {
		if p, ok, err := parseFakeIPRange(raw); err == nil && ok && !seen[p] {
			seen[p] = true
			prefixes = append(prefixes, p)
		}
	}
	sort.Slice(prefixes, func(i, j int) bool { return prefixes[i].String() < prefixes[j].String() })
	managedDNSFakeIPRanges.Store(&prefixes)
}

func managedDNSIsFakeAddress(addr netip.Addr) bool {
	ranges := managedDNSFakeIPRanges.Load()
	if ranges == nil {
		return addr.Is4() && netip.MustParsePrefix("198.18.0.0/15").Contains(addr)
	}
	for _, p := range *ranges {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// managedDoHPublicIP maps a well-known DoH host back to its public resolver
// address, used only when the system resolver returns nothing but fake-IPs.
func managedDoHPublicIP(host string) (netip.Addr, bool) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for address, doh := range publicDoH {
		endpoint, err := url.Parse(doh)
		if err != nil || endpoint.Hostname() != host {
			continue
		}
		if ip, parseErr := netip.ParseAddr(address); parseErr == nil {
			return ip, true
		}
	}
	return netip.Addr{}, false
}

// managedDoHDialContext resolves a DoH host without trusting fake-IP answers:
// real addresses are tried in order, and when every answer is fake the known
// public resolver address is used instead. SNI still comes from the URL host.
func managedDoHDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{}
	if _, parseErr := netip.ParseAddr(host); parseErr == nil {
		return dialer.DialContext(ctx, network, address)
	}
	answers, lookupErr := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	real := make([]netip.Addr, 0, len(answers)+1)
	for _, answer := range answers {
		answer = answer.Unmap()
		if !managedDNSIsFakeAddress(answer) {
			real = append(real, answer)
		}
	}
	if ip, ok := managedDoHPublicIP(host); ok && !managedDNSIsFakeAddress(ip) {
		already := false
		for _, existing := range real {
			if existing == ip {
				already = true
				break
			}
		}
		if !already {
			real = append(real, ip)
		}
	}
	if len(real) == 0 {
		if lookupErr != nil {
			return nil, lookupErr
		}
		return nil, fmt.Errorf("DNS-over-HTTPS host %s resolves only to fake addresses", host)
	}
	var lastErr error
	for _, ip := range real {
		conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	return nil, lastErr
}

func exchangeManagedDNSHTTPClient(ctx context.Context, wire []byte, server string, client *http.Client) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, server, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/dns-message")
	request.Header.Set("Accept", "application/dns-message")
	result, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer result.Body.Close()
	if result.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DNS-over-HTTPS returned HTTP %d", result.StatusCode)
	}
	contentType, _, err := mime.ParseMediaType(result.Header.Get("Content-Type"))
	if err != nil || contentType != "application/dns-message" {
		return nil, errors.New("invalid DNS-over-HTTPS content type")
	}
	response, err := io.ReadAll(io.LimitReader(result.Body, 65536))
	if len(response) > 65535 {
		return nil, errors.New("DNS-over-HTTPS response exceeds wire size limit")
	}
	return response, err
}
