package service

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/relaykit/dto"
	utls "github.com/refraction-networking/utls"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCodexClientHelloHasNoALPNAndUsesHybridKeyShare(t *testing.T) {
	spec := codexClientHelloSpec()
	require.Len(t, spec.CipherSuites, 30)
	assert.Equal(t, uint16(0x1302), spec.CipherSuites[0])

	var keyShare *utls.KeyShareExtension
	for _, extension := range spec.Extensions {
		_, isALPN := extension.(*utls.ALPNExtension)
		assert.False(t, isALPN, "Codex profile must not advertise ALPN")
		if candidate, ok := extension.(*utls.KeyShareExtension); ok {
			keyShare = candidate
		}
	}
	require.NotNil(t, keyShare)
	require.Len(t, keyShare.KeyShares, 2)
	assert.Equal(t, utls.X25519MLKEM768, keyShare.KeyShares[0].Group)
	assert.Equal(t, utls.X25519, keyShare.KeyShares[1].Group)
}

func TestCodexTLSHTTPClientUsesCodexClientHello(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()

	client, err := GetCodexHTTPClientWithProxySettings("", dto.ChannelSettings{TLSInsecureSkipVerify: true})
	require.NoError(t, err)
	response, err := client.Get(server.URL)
	require.NoError(t, err)
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, response.StatusCode)
	assert.Equal(t, "ok", string(body))
	assert.Equal(t, 1, response.ProtoMajor, "Codex profile has no ALPN and should use HTTP/1.1")
}

func TestCodexTLSHTTPClientThroughHTTPProxy(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()

	proxyListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer proxyListener.Close()
	proxyDone := make(chan struct{})
	go func() {
		defer close(proxyDone)
		for {
			conn, acceptErr := proxyListener.Accept()
			if acceptErr != nil {
				return
			}
			go serveTestConnectProxy(conn)
		}
	}()

	proxyURL := "http://user:pass@" + proxyListener.Addr().String()
	client, err := GetCodexHTTPClientWithProxySettings(proxyURL, dto.ChannelSettings{TLSInsecureSkipVerify: true})
	require.NoError(t, err)
	response, err := client.Get(server.URL)
	require.NoError(t, err)
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, response.StatusCode)
	assert.Equal(t, "ok", string(body))
	_ = proxyListener.Close()
	<-proxyDone
}

func serveTestConnectProxy(client net.Conn) {
	defer client.Close()
	reader := bufio.NewReader(client)
	request, err := http.ReadRequest(reader)
	if err != nil || request.Method != http.MethodConnect {
		return
	}
	if request.Header.Get("Proxy-Authorization") == "" {
		_, _ = client.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"))
		return
	}
	target, err := net.DialTimeout("tcp", request.Host, 5*time.Second)
	if err != nil {
		_, _ = client.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return
	}
	defer target.Close()
	_, _ = client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(target, reader)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, target)
		done <- struct{}{}
	}()
	<-done
}

func TestCodexTLSHTTPClientFallsBackForHTTPUpstream(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("plain"))
	}))
	defer server.Close()

	client, err := GetCodexHTTPClientWithProxySettings("", dto.ChannelSettings{})
	require.NoError(t, err)
	response, err := client.Get(server.URL)
	require.NoError(t, err)
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, response.StatusCode)
	assert.Equal(t, "plain", strings.TrimSpace(string(body)))
}
