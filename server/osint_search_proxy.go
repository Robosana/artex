package server

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/notify"
)

// osintSearchProxy is a loopback-only CONNECT proxy used for one OSINT search
// call. WebSearchProbe has no redirect hook, so the proxy enforces the egress
// boundary instead: it tunnels only to the selected provider's HTTPS authority.
// A redirect to any other host or port is refused before credentials can leave.
type osintSearchProxy struct {
	listener        net.Listener
	allowedHost     string
	allowedPort     string
	upstream        *url.URL
	upstreamTLSName string
	authUser        string
	authPass        string

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
	once   sync.Once
}

func normalizeOSINTProxyPort(u *url.URL) {
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Port() != "" {
		return
	}
	port := ""
	switch u.Scheme {
	case "http":
		port = "80"
	case "https":
		port = "443"
	case "socks5":
		port = "1080"
	}
	if port != "" {
		u.Host = net.JoinHostPort(u.Hostname(), port)
	}
}

func newOSINTSearchProxy(ctx context.Context, backend, upstream, upstreamTLSName string) (*osintSearchProxy, error) {
	endpoint := osintSearchEndpoint(backend)
	if endpoint == nil {
		return nil, fmt.Errorf("unknown search backend")
	}
	return newOSINTSearchProxyForTarget(ctx, endpoint.Hostname(), "443", upstream, upstreamTLSName)
}

func newOSINTSearchProxyForTarget(ctx context.Context, host, port, upstreamRaw, upstreamTLSName string) (*osintSearchProxy, error) {
	var upstream *url.URL
	if strings.TrimSpace(upstreamRaw) != "" {
		u, err := url.Parse(strings.TrimSpace(upstreamRaw))
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("invalid search proxy")
		}
		switch strings.ToLower(u.Scheme) {
		case "http", "https", "socks5":
		default:
			return nil, fmt.Errorf("unsupported search proxy scheme")
		}
		normalizeOSINTProxyPort(u)
		upstream = u
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	token, err := randomOSINTProxyToken()
	if err != nil {
		_ = listener.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	p := &osintSearchProxy{
		listener:        listener,
		allowedHost:     strings.ToLower(host),
		allowedPort:     port,
		upstream:        upstream,
		upstreamTLSName: upstreamTLSName,
		authUser:        "osint",
		authPass:        token,
		ctx:             ctx,
		cancel:          cancel,
		done:            make(chan struct{}),
		conns:           map[net.Conn]struct{}{},
	}
	go func() {
		select {
		case <-ctx.Done():
			p.Close()
		case <-p.done:
		}
	}()
	go p.accept()
	return p, nil
}

func randomOSINTProxyToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func (p *osintSearchProxy) URL() string {
	u := &url.URL{
		Scheme: "http",
		User:   url.UserPassword(p.authUser, p.authPass),
		Host:   p.listener.Addr().String(),
	}
	return u.String()
}

func (p *osintSearchProxy) Addr() string {
	return p.listener.Addr().String()
}

func (p *osintSearchProxy) authHeader() string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(p.authUser+":"+p.authPass))
}

func (p *osintSearchProxy) authorized(req *http.Request) bool {
	const prefix = "Basic "
	header := req.Header.Get("Proxy-Authorization")
	if !strings.HasPrefix(header, prefix) {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(header, prefix))
	if err != nil {
		return false
	}
	user, pass, ok := strings.Cut(string(decoded), ":")
	if !ok {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(user), []byte(p.authUser)) == 1 &&
		subtle.ConstantTimeCompare([]byte(pass), []byte(p.authPass)) == 1
}

func (p *osintSearchProxy) Close() {
	p.once.Do(func() {
		close(p.done)
		p.cancel()
		_ = p.listener.Close()
		p.mu.Lock()
		p.closed = true
		for conn := range p.conns {
			_ = conn.Close()
		}
		p.conns = map[net.Conn]struct{}{}
		p.mu.Unlock()
	})
}

func (p *osintSearchProxy) track(conn net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	p.conns[conn] = struct{}{}
	return true
}

func (p *osintSearchProxy) untrack(conn net.Conn) {
	p.mu.Lock()
	delete(p.conns, conn)
	p.mu.Unlock()
}

func (p *osintSearchProxy) accept() {
	for {
		conn, err := p.listener.Accept()
		if err != nil {
			return
		}
		if !p.track(conn) {
			_ = conn.Close()
			continue
		}
		go func() {
			defer p.untrack(conn)
			defer conn.Close()
			p.handle(conn)
		}()
	}
}

func (p *osintSearchProxy) handle(client net.Conn) {
	if deadline, ok := p.ctx.Deadline(); ok {
		_ = client.SetDeadline(deadline)
	}
	reader := bufio.NewReader(client)
	req, err := http.ReadRequest(reader)
	if err != nil {
		return
	}
	if !p.authorized(req) {
		writeOSINTProxyError(client, http.StatusProxyAuthRequired)
		return
	}
	if req.Method != http.MethodConnect {
		writeOSINTProxyError(client, http.StatusMethodNotAllowed)
		return
	}
	target := req.Host
	if target == "" {
		target = req.URL.Host
	}
	host, port, err := net.SplitHostPort(target)
	if err != nil || !strings.EqualFold(host, p.allowedHost) || port != p.allowedPort {
		writeOSINTProxyError(client, http.StatusForbidden)
		return
	}
	upstream, upstreamReader, err := p.dial(target)
	if err != nil {
		writeOSINTProxyError(client, http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, reader)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, upstreamReader)
		done <- struct{}{}
	}()
	select {
	case <-done:
	case <-p.ctx.Done():
	}
}

// osintSearchDialContext resolves and dials only public addresses. The search
// proxy's CONNECT authority is checked separately, but a poisoned resolver
// could still point a provider name at an internal service. The model URL
// guard's dial control rejects loopback, RFC1918, link-local, shared and
// reserved addresses. The notification stack's local-target escape hatch is
// honored for tests, but it still goes through the notification guard so
// metadata, management-network and NAT64 destinations remain blocked.
func osintSearchDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if notify.AllowLocalTargets() {
		return notify.GuardedDialContext(ctx, network, address)
	}
	dialer := &net.Dialer{Control: newModelURLGuard(&Server{}).blockDial}
	return dialer.DialContext(ctx, network, address)
}

func (p *osintSearchProxy) dial(target string) (net.Conn, io.Reader, error) {
	if p.upstream == nil {
		conn, err := osintSearchDialContext(p.ctx, "tcp", target)
		if err != nil {
			return nil, nil, err
		}
		return conn, conn, nil
	}
	raw, err := osintSearchDialContext(p.ctx, "tcp", p.upstream.Host)
	if err != nil {
		return nil, nil, err
	}
	if deadline, ok := p.ctx.Deadline(); ok {
		_ = raw.SetDeadline(deadline)
	}
	switch strings.ToLower(p.upstream.Scheme) {
	case "http":
		reader := bufio.NewReader(raw)
		if err := httpConnect(raw, reader, target, p.upstream.User); err != nil {
			_ = raw.Close()
			return nil, nil, err
		}
		return raw, reader, nil
	case "https":
		serverName := p.upstreamTLSName
		if serverName == "" {
			serverName = p.upstream.Hostname()
		}
		tlsConn := tls.Client(raw, &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12})
		if err := tlsConn.HandshakeContext(p.ctx); err != nil {
			_ = raw.Close()
			return nil, nil, err
		}
		reader := bufio.NewReader(tlsConn)
		if err := httpConnect(tlsConn, reader, target, p.upstream.User); err != nil {
			_ = tlsConn.Close()
			return nil, nil, err
		}
		return tlsConn, reader, nil
	case "socks5":
		reader := bufio.NewReader(raw)
		if _, err := socks5Greet(raw, p.upstream.User); err != nil {
			_ = raw.Close()
			return nil, nil, err
		}
		host, port, err := net.SplitHostPort(target)
		if err != nil {
			_ = raw.Close()
			return nil, nil, err
		}
		if err := socks5Connect(raw, reader, host, port); err != nil {
			_ = raw.Close()
			return nil, nil, err
		}
		return raw, reader, nil
	default:
		_ = raw.Close()
		return nil, nil, fmt.Errorf("unsupported search proxy scheme")
	}
}

func writeOSINTProxyError(w io.Writer, status int) {
	_, _ = fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", status, http.StatusText(status))
}
