package service

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/relaykit/dto"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/proxy"
)

// Codex 渠道使用官方 Codex CLI 的 TLS ClientHello。Codex CLI 在本项目
// 主要部署环境中走 OpenSSL 3.5 形态，且不发送 ALPN 扩展；其 HTTPS 请求
// 实际运行在 HTTP/1.1 上。这里只改变 TLS 握手，不改变请求路径、认证头、
// 代理或响应处理。
const (
	codexTLSProfileName     = "Codex CLI (OpenSSL 3.5)"
	codexTLSHandshakeWindow = 15 * time.Second
)

var (
	codexCipherSuites = []uint16{
		0x1302, 0x1303, 0x1301,
		0xc02c, 0xc030, 0x009f, 0xcca9, 0xcca8, 0xccaa,
		0xc02b, 0xc02f, 0x009e,
		0xc024, 0xc028, 0x006b, 0xc023, 0xc027, 0x0067,
		0xc00a, 0xc014, 0x0039, 0xc009, 0xc013, 0x0033,
		0x009d, 0x009c, 0x003d, 0x003c, 0x0035, 0x002f,
	}
	codexCurves              = []uint16{0x11ec, 0x001d, 0x0017, 0x001e, 0x0018, 0x0019, 0x0100, 0x0101}
	codexKeyShares           = []uint16{0x11ec, 0x001d}
	codexSignatureAlgorithms = []uint16{
		0x0905, 0x0906, 0x0904, 0x0403, 0x0503, 0x0603,
		0x0807, 0x0808, 0x081a, 0x081b, 0x081c, 0x0809,
		0x080a, 0x080b, 0x0804, 0x0805, 0x0806, 0x0401,
		0x0501, 0x0601, 0x0303, 0x0301, 0x0302, 0x0402,
		0x0502, 0x0602,
	}
	codexPointFormats   = []uint16{0, 1, 2}
	codexExtensionOrder = []uint16{
		65281, 0, 11, 10, 35, 22, 23, 13, 43, 45, 51,
	}
)

type codexTLSClientCache struct {
	mu      sync.RWMutex
	clients map[string]*http.Client
}

var codexTLSHTTPClients = &codexTLSClientCache{clients: make(map[string]*http.Client)}

// GetCodexHTTPClientWithProxySettings returns a client for the Codex
// subscription channel. HTTPS requests use the official Codex CLI TLS
// ClientHello for direct, HTTP and SOCKS5 proxies. A plain HTTP upstream or
// an HTTPS proxy keeps using the standard relay client because the latter
// requires TLS to the proxy before CONNECT and is not covered by the Codex
// ClientHello profile.
func GetCodexHTTPClientWithProxySettings(rawProxyURL string, settings dto.ChannelSettings) (*http.Client, error) {
	rawProxyURL = strings.TrimSpace(rawProxyURL)
	var explicitProxyURL *url.URL
	if rawProxyURL != "" {
		parsedURL, _, err := common.ParseProxyURLRuntime(rawProxyURL)
		if err != nil {
			return nil, err
		}
		explicitProxyURL = parsedURL
	}
	if explicitProxyURL != nil && strings.EqualFold(explicitProxyURL.Scheme, "https") {
		return GetHttpClientWithProxySettings(rawProxyURL, settings)
	}

	cacheKey := rawProxyURL + "\x00" + NormalizeHTTPTransportPolicy(settings).cacheKeyPart()
	codexTLSHTTPClients.mu.RLock()
	client := codexTLSHTTPClients.clients[cacheKey]
	codexTLSHTTPClients.mu.RUnlock()
	if client != nil {
		return client, nil
	}

	client = newRelayHTTPClient(&codexTLSRoundTripper{
		explicitProxy:      explicitProxyURL,
		insecureSkipVerify: settings.TLSInsecureSkipVerify,
		settings:           settings,
		clients:            make(map[string]*http.Client),
	})

	codexTLSHTTPClients.mu.Lock()
	if existing := codexTLSHTTPClients.clients[cacheKey]; existing != nil {
		codexTLSHTTPClients.mu.Unlock()
		client.CloseIdleConnections()
		return existing, nil
	}
	codexTLSHTTPClients.clients[cacheKey] = client
	codexTLSHTTPClients.mu.Unlock()
	return client, nil
}

// codexTLSRoundTripper picks a child client per destination/proxy. Keeping
// this layer lets a channel without an explicit proxy still honor
// HTTP(S)_PROXY environment settings while preserving the Codex profile.
type codexTLSRoundTripper struct {
	explicitProxy      *url.URL
	insecureSkipVerify bool
	settings           dto.ChannelSettings

	mu      sync.RWMutex
	clients map[string]*http.Client
}

func (rt *codexTLSRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, fmt.Errorf("codex TLS round trip: nil request URL")
	}

	proxyURL := rt.explicitProxy
	if proxyURL == nil {
		var err error
		proxyURL, err = http.ProxyFromEnvironment(req)
		if err != nil {
			return nil, err
		}
	}

	// Plain HTTP has no ClientHello. HTTPS proxies need TLS before CONNECT.
	// Both preserve the standard relay behavior and skip the Codex profile.
	if !strings.EqualFold(req.URL.Scheme, "https") ||
		(proxyURL != nil && strings.EqualFold(proxyURL.Scheme, "https")) {
		proxy := ""
		if proxyURL != nil {
			proxy = proxyURL.String()
		}
		client, err := GetHttpClientWithProxySettings(proxy, rt.settings)
		if err != nil {
			return nil, err
		}
		transport := client.Transport
		if transport == nil {
			transport = http.DefaultTransport
		}
		return transport.RoundTrip(req)
	}

	client, err := rt.clientForProxy(proxyURL)
	if err != nil {
		return nil, err
	}
	return client.Transport.RoundTrip(req)
}

func (rt *codexTLSRoundTripper) clientForProxy(proxyURL *url.URL) (*http.Client, error) {
	key := "direct"
	if proxyURL != nil {
		key = proxyURL.String()
	}
	rt.mu.RLock()
	client := rt.clients[key]
	rt.mu.RUnlock()
	if client != nil {
		return client, nil
	}

	transport := newRelayHTTPTransport()
	transport.Proxy = nil
	transport.ForceAttemptHTTP2 = false
	transport.TLSNextProto = make(map[string]func(string, *tls.Conn) http.RoundTripper)
	transport.DialTLSContext = (&codexTLSDialer{
		proxyURL:           proxyURL,
		insecureSkipVerify: rt.insecureSkipVerify,
	}).DialTLSContext
	client = newRelayHTTPClient(transport)

	rt.mu.Lock()
	if existing := rt.clients[key]; existing != nil {
		rt.mu.Unlock()
		client.CloseIdleConnections()
		return existing, nil
	}
	rt.clients[key] = client
	rt.mu.Unlock()
	return client, nil
}

type codexTLSDialer struct {
	proxyURL           *url.URL
	insecureSkipVerify bool
}

func (d *codexTLSDialer) DialTLSContext(ctx context.Context, network, addr string) (net.Conn, error) {
	rawConn, err := d.dialTunnel(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return d.handshake(ctx, rawConn, addr)
}

func (d *codexTLSDialer) dialTunnel(ctx context.Context, network, addr string) (net.Conn, error) {
	if d.proxyURL == nil {
		return (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext(ctx, network, addr)
	}
	switch strings.ToLower(d.proxyURL.Scheme) {
	case "http":
		return dialHTTPProxyTunnel(ctx, d.proxyURL, addr)
	case "socks5", "socks5h":
		forward := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
		dialer, err := proxy.FromURL(d.proxyURL, forward)
		if err != nil {
			return nil, err
		}
		if contextDialer, ok := dialer.(proxy.ContextDialer); ok {
			return contextDialer.DialContext(ctx, network, addr)
		}
		return dialer.Dial(network, addr)
	default:
		return nil, fmt.Errorf("codex TLS: unsupported proxy scheme %q", d.proxyURL.Scheme)
	}
}

func dialHTTPProxyTunnel(ctx context.Context, proxyURL *url.URL, targetAddr string) (net.Conn, error) {
	proxyAddr := proxyURL.Host
	if proxyURL.Port() == "" {
		port := "80"
		if strings.EqualFold(proxyURL.Scheme, "https") {
			port = "443"
		}
		proxyAddr = net.JoinHostPort(proxyURL.Hostname(), port)
	}
	conn, err := (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("codex TLS: connect proxy: %w", err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(codexTLSHandshakeWindow))
	}

	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: targetAddr},
		Host:   targetAddr,
		Header: make(http.Header),
	}
	if proxyURL.User != nil {
		username := proxyURL.User.Username()
		password, _ := proxyURL.User.Password()
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(username+":"+password)))
	}
	if err := req.Write(conn); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("codex TLS: write proxy CONNECT: %w", err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("codex TLS: read proxy CONNECT response: %w", err)
	}
	if response.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("codex TLS: proxy CONNECT failed: %s", response.Status)
	}
	return conn, nil
}

func (d *codexTLSDialer) handshake(ctx context.Context, conn net.Conn, addr string) (net.Conn, error) {
	_ = conn.SetDeadline(time.Time{})
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(codexTLSHandshakeWindow))
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	uConn := utls.UClient(conn, &utls.Config{
		ServerName:         host,
		InsecureSkipVerify: d.insecureSkipVerify,
	}, utls.HelloCustom)
	if err := uConn.ApplyPreset(codexClientHelloSpec()); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("codex TLS: apply ClientHello: %w", err)
	}
	if err := uConn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("codex TLS: handshake: %w", err)
	}
	_ = conn.SetDeadline(time.Time{})
	return uConn, nil
}

func codexClientHelloSpec() *utls.ClientHelloSpec {
	ciphers := append([]uint16(nil), codexCipherSuites...)
	curves := make([]utls.CurveID, len(codexCurves))
	for i, curve := range codexCurves {
		curves[i] = utls.CurveID(curve)
	}
	signatureAlgorithms := make([]utls.SignatureScheme, len(codexSignatureAlgorithms))
	for i, algorithm := range codexSignatureAlgorithms {
		signatureAlgorithms[i] = utls.SignatureScheme(algorithm)
	}
	keyShares := make([]utls.KeyShare, len(codexKeyShares))
	for i, group := range codexKeyShares {
		keyShares[i] = utls.KeyShare{Group: utls.CurveID(group)}
	}
	pointFormats := make([]uint8, len(codexPointFormats))
	for i, format := range codexPointFormats {
		pointFormats[i] = uint8(format)
	}

	extensions := make([]utls.TLSExtension, 0, len(codexExtensionOrder))
	for _, extensionID := range codexExtensionOrder {
		switch extensionID {
		case 65281:
			extensions = append(extensions, &utls.RenegotiationInfoExtension{})
		case 0:
			extensions = append(extensions, &utls.SNIExtension{})
		case 11:
			extensions = append(extensions, &utls.SupportedPointsExtension{SupportedPoints: pointFormats})
		case 10:
			extensions = append(extensions, &utls.SupportedCurvesExtension{Curves: curves})
		case 35:
			extensions = append(extensions, &utls.SessionTicketExtension{})
		case 23:
			extensions = append(extensions, &utls.ExtendedMasterSecretExtension{})
		case 13:
			extensions = append(extensions, &utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: signatureAlgorithms})
		case 43:
			extensions = append(extensions, &utls.SupportedVersionsExtension{Versions: []uint16{utls.VersionTLS13, utls.VersionTLS12}})
		case 45:
			extensions = append(extensions, &utls.PSKKeyExchangeModesExtension{Modes: []uint8{uint8(utls.PskModeDHE)}})
		case 51:
			extensions = append(extensions, &utls.KeyShareExtension{KeyShares: keyShares})
		default:
			// encrypt_then_mac (22) is an empty extension.
			extensions = append(extensions, &utls.GenericExtension{Id: extensionID})
		}
	}

	return &utls.ClientHelloSpec{
		CipherSuites:       ciphers,
		CompressionMethods: []uint8{0},
		Extensions:         extensions,
		TLSVersMax:         utls.VersionTLS13,
		TLSVersMin:         utls.VersionTLS12,
	}
}
