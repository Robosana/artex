package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/notify"
)

func readCONNECTStatus(t *testing.T, conn net.Conn, target, authHeader string) (string, *bufio.Reader) {
	t.Helper()
	if authHeader != "" {
		authHeader = "Proxy-Authorization: " + authHeader + "\r\n"
	}
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", target, target, authHeader); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	line, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	for {
		header, err := reader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if header == "\r\n" || header == "\n" {
			break
		}
	}
	return line, reader
}

func tunneledGET(t *testing.T, conn net.Conn, reader *bufio.Reader) string {
	t.Helper()
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func TestOSINTSearchProxyRestrictsConnectTarget(t *testing.T) {
	t.Setenv(notify.AllowLocalTargetsEnv, "1")
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(target.Close)
	targetURL := strings.TrimPrefix(target.URL, "http://")
	host, port, err := net.SplitHostPort(targetURL)
	if err != nil {
		t.Fatal(err)
	}

	proxy, err := newOSINTSearchProxyForTarget(context.Background(), host, port, "", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.Close)
	proxyAddr := proxy.Addr()

	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	status, reader := readCONNECTStatus(t, conn, targetURL, proxy.authHeader())
	if !strings.Contains(status, "200") {
		t.Fatalf("CONNECT status = %q, want 200", status)
	}
	if body := tunneledGET(t, conn, reader); body != "ok" {
		t.Fatalf("tunneled body = %q, want ok", body)
	}
	_ = conn.Close()

	denied, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer denied.Close()
	status, _ = readCONNECTStatus(t, denied, "example.com:443", proxy.authHeader())
	if !strings.Contains(status, "403") {
		t.Fatalf("cross-host CONNECT status = %q, want 403", status)
	}
	_ = denied.Close()

	unauthenticated, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer unauthenticated.Close()
	status, _ = readCONNECTStatus(t, unauthenticated, targetURL, "")
	if !strings.Contains(status, "407") {
		t.Fatalf("unauthenticated CONNECT status = %q, want 407", status)
	}
}

func TestOSINTSearchProxyRefusesPrivateTargetWithoutOptIn(t *testing.T) {
	t.Setenv(notify.AllowLocalTargetsEnv, "")
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "should not be reached")
	}))
	t.Cleanup(target.Close)
	host, port, err := net.SplitHostPort(strings.TrimPrefix(target.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := newOSINTSearchProxyForTarget(context.Background(), host, port, "", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.Close)
	conn, err := net.DialTimeout("tcp", proxy.Addr(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	status, _ := readCONNECTStatus(t, conn, net.JoinHostPort(host, port), proxy.authHeader())
	if !strings.Contains(status, "502") {
		t.Fatalf("private target CONNECT status = %q, want 502", status)
	}
}

func TestOSINTSearchDialLocalOptInStillBlocksMetadata(t *testing.T) {
	t.Setenv(notify.AllowLocalTargetsEnv, "1")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := osintSearchDialContext(ctx, "tcp", "169.254.169.254:80")
	if err == nil {
		_ = conn.Close()
		t.Fatal("metadata address was reachable with the local-target opt-in")
	}
	if !strings.Contains(err.Error(), "metadata") {
		t.Fatalf("metadata dial error = %q, want metadata refusal", err)
	}
}

func TestOSINTSearchProxyBlocksCrossOriginRedirect(t *testing.T) {
	t.Setenv(notify.AllowLocalTargetsEnv, "1")
	var targetHits atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHits.Add(1)
		_, _ = io.WriteString(w, "should not be reached")
	}))
	t.Cleanup(target.Close)

	redirector := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redirector.Close)
	host, port, err := net.SplitHostPort(strings.TrimPrefix(redirector.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}

	proxy, err := newOSINTSearchProxyForTarget(context.Background(), host, port, "", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.Close)
	proxyURL, err := url.Parse(proxy.URL())
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // test-only local TLS
	}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport}
	req, err := http.NewRequest(http.MethodPost, redirector.URL, strings.NewReader("secret query"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("x-api-key", "secret")
	if _, err := client.Do(req); err == nil {
		t.Fatal("cross-origin redirect unexpectedly succeeded")
	}
	if targetHits.Load() != 0 {
		t.Fatalf("redirect target received %d requests, want 0", targetHits.Load())
	}
}

func TestOSINTSearchProxyChainsThroughHTTPUpstream(t *testing.T) {
	t.Setenv(notify.AllowLocalTargetsEnv, "1")
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	t.Cleanup(target.Close)
	targetAuthority := strings.TrimPrefix(target.URL, "http://")
	host, port, err := net.SplitHostPort(targetAuthority)
	if err != nil {
		t.Fatal(err)
	}

	seenTarget := make(chan string, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT required", http.StatusMethodNotAllowed)
			return
		}
		seenTarget <- r.Host
		serverConn, err := net.DialTimeout("tcp", r.Host, 5*time.Second)
		if err != nil {
			http.Error(w, "bad target", http.StatusBadGateway)
			return
		}
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			t.Error("upstream does not support hijacking")
			_ = serverConn.Close()
			return
		}
		clientConn, _, err := hijacker.Hijack()
		if err != nil {
			_ = serverConn.Close()
			return
		}
		_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		go func() {
			_, _ = io.Copy(serverConn, clientConn)
			_ = serverConn.Close()
			_ = clientConn.Close()
		}()
		_, _ = io.Copy(clientConn, serverConn)
	}))
	t.Cleanup(upstream.Close)

	proxy, err := newOSINTSearchProxyForTarget(context.Background(), host, port, upstream.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.Close)

	conn, err := net.DialTimeout("tcp", proxy.Addr(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	status, reader := readCONNECTStatus(t, conn, targetAuthority, proxy.authHeader())
	if !strings.Contains(status, "200") {
		t.Fatalf("CONNECT status = %q, want 200", status)
	}
	if body := tunneledGET(t, conn, reader); body != "upstream-ok" {
		t.Fatalf("tunneled body = %q, want upstream-ok", body)
	}
	select {
	case got := <-seenTarget:
		if got != targetAuthority {
			t.Fatalf("upstream target = %q, want %q", got, targetAuthority)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("upstream proxy did not see CONNECT")
	}
}

func TestOSINTSearchProxyNormalizesUpstream(t *testing.T) {
	httpsProxy, err := newOSINTSearchProxyForTarget(context.Background(), "example.com", "443", "https://proxy.example", "proxy.example")
	if err != nil {
		t.Fatal(err)
	}
	if httpsProxy.upstream.Host != "proxy.example:443" || httpsProxy.upstreamTLSName != "proxy.example" {
		t.Fatalf("https upstream = %q, TLS name %q", httpsProxy.upstream.Host, httpsProxy.upstreamTLSName)
	}
	httpsProxy.Close()

	socksProxy, err := newOSINTSearchProxyForTarget(context.Background(), "example.com", "443", "socks5://proxy.example", "")
	if err != nil {
		t.Fatal(err)
	}
	defer socksProxy.Close()
	if socksProxy.upstream.Host != "proxy.example:1080" {
		t.Fatalf("socks5 upstream = %q, want default port 1080", socksProxy.upstream.Host)
	}
}

func TestOSINTWebSearchUsesLoopbackGuard(t *testing.T) {
	cfg := actool.WebSearchConfig{Backend: "ddgs", BraveAPIKey: "secret"}
	var probeCfg actool.WebSearchConfig
	search := osintWebSearchWithProbe(osintWebSearchSettings{Config: cfg}, func(_ context.Context, got actool.WebSearchConfig, _ string, _ int) ([]actool.SearchResult, error) {
		probeCfg = got
		return []actool.SearchResult{{Title: "title", URL: "https://github.com/alice", Description: "snippet"}}, nil
	})
	results, err := search(context.Background(), "query", 3)
	if err != nil {
		t.Fatal(err)
	}
	proxyURL, err := url.Parse(probeCfg.Proxy)
	if err != nil {
		t.Fatal(err)
	}
	if proxyURL.Hostname() != "127.0.0.1" || proxyURL.User == nil {
		t.Fatalf("probe proxy = %q, want an authenticated loopback guard", probeCfg.Proxy)
	}
	if probeCfg.Backend != cfg.Backend || probeCfg.BraveAPIKey != cfg.BraveAPIKey {
		t.Fatalf("probe config lost backend/credentials: %+v", probeCfg)
	}
	if len(results) != 1 || results[0].URL != "https://github.com/alice" || results[0].Description != "snippet" {
		t.Fatalf("results = %+v", results)
	}
}
