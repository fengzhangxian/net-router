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
	"strconv"
	"strings"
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

func exchangeManagedDNSHTTPS(ctx context.Context, wire []byte, server string) ([]byte, error) {
	endpoint, err := url.Parse(server)
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.Fragment != "" {
		return nil, errors.New("invalid DNS-over-HTTPS URL")
	}
	transport := &http.Transport{Proxy: nil}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("DNS-over-HTTPS redirects are not allowed")
	}}
	return exchangeManagedDNSHTTPClient(ctx, wire, server, client)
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
