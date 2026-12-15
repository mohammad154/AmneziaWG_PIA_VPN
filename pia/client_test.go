// SPDX-License-Identifier: MIT

package pia

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseRegionsFirstLine(t *testing.T) {
	catalog := `{"regions":[{"id":"nl","name":"آمستردام","country":"NL","offline":false,"servers":{"awg":[{"ip":"192.0.2.9","cn":"nl.example.com","port":"1338"}]}},{"id":"be","name":"Belgium","country":"BE","offline":true},{"id":"../bad"},{"id":"NL"}]}`
	got, err := ParseRegions(strings.NewReader(catalog + "\r\nnot JSON (signature)"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Name != "آمستردام" || got[0].Country != "NL" || got[0].Offline || !got[1].Offline {
		t.Fatal("catalog lost Unicode or offline field, or accepted duplicate/unsafe IDs")
	}
	if len(got[0].servers["awg"]) != 1 || parsePort(got[0].servers["awg"][0].Port, 1) != 1338 {
		t.Fatal("missing AWG server or advertised port")
	}
	for _, data := range []string{"", "\n" + catalog, "not-json\n" + catalog, `{"regions":null}`, `{"regions":[]}`} {
		if _, err := ParseRegions(strings.NewReader(data)); err == nil {
			t.Fatal("accepted invalid first-line catalog")
		}
	}
}

var testServerKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x88}, 32))

func replyMap() map[string]any {
	return map[string]any{
		"status": "OK", "peer_ip": "10.10.2.9/24", "server_key": testServerKey, "server_port": "12345",
		"dns_servers": []string{"10.0.0.241"},
		"obfuscation": map[string]any{"jc": 3, "jmin": "40", "jmax": 70, "s1": 2, "s2": 3, "h1": 256, "h2": "4294967295", "h3": 258, "h4": "259"},
	}
}

func encode(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestResponseValidation(t *testing.T) {
	mutate := map[string]func(map[string]any){
		"not OK":            func(m map[string]any) { m["status"] = "ERROR" },
		"newline key":       func(m map[string]any) { m["server_key"] = testServerKey[:9] + "\n" + testServerKey[9:] },
		"zero key":          func(m map[string]any) { m["server_key"] = base64.StdEncoding.EncodeToString(make([]byte, 32)) },
		"bad IP":            func(m map[string]any) { m["peer_ip"] = "10.0.0.1\nPrivateKey = 123" },
		"not IPv4":          func(m map[string]any) { m["peer_ip"] = "::1" },
		"DNS injection":     func(m map[string]any) { m["dns_servers"] = []string{"10.0.0.1\nMTU=1"} },
		"missing parameter": func(m map[string]any) { delete(m["obfuscation"].(map[string]any), "s2") },
		"missing object":    func(m map[string]any) { delete(m, "obfuscation") },
		"negative":          func(m map[string]any) { m["obfuscation"].(map[string]any)["jmin"] = -10 },
		"not integer":       func(m map[string]any) { m["obfuscation"].(map[string]any)["h4"] = 5.5 },
		"overflow":          func(m map[string]any) { m["obfuscation"].(map[string]any)["h4"] = uint64(1) << 32 },
		"WG header":         func(m map[string]any) { m["obfuscation"].(map[string]any)["h4"] = 4 },
		"duplicate header":  func(m map[string]any) { m["obfuscation"].(map[string]any)["h4"] = 256 },
		"invalid range":     func(m map[string]any) { m["obfuscation"].(map[string]any)["jmin"] = 1000 },
	}
	for name, f := range mutate {
		t.Run(name, func(t *testing.T) {
			m := replyMap()
			f(m)
			if _, err := parseRegistration(bytes.NewReader(encode(t, m)), false, AWGPort); err == nil {
				t.Fatal("invalid response accepted")
			}
		})
	}
	for _, malformed := range []string{`[]`, `{"status":"OK"} trailing junk`, strings.Repeat(" ", maxReply+1)} {
		if _, err := parseRegistration(strings.NewReader(malformed), false, AWGPort); err == nil {
			t.Fatal("malformed response accepted")
		}
	}
}

func TestRenderExactConfig(t *testing.T) {
	reply, err := parseRegistration(bytes.NewReader(encode(t, replyMap())), false, AWGPort)
	if err != nil {
		t.Fatal(err)
	}
	const fixturePrivate = "test-only-private-key"
	c, err := renderConfig("nl", "198.51.100.2", fixturePrivate, reply, false, Options{})
	if err != nil {
		t.Fatal(err)
	}
	want := `[Interface]
PrivateKey = test-only-private-key
Address = 10.10.2.9/32
DNS = 10.0.0.241
MTU = 1280
Jc = 3
Jmin = 40
Jmax = 70
S1 = 2
S2 = 3
H1 = 256
H2 = 4294967295
H3 = 258
H4 = 259

[Peer]
PublicKey = ` + testServerKey + `
AllowedIPs = 0.0.0.0/0
Endpoint = 198.51.100.2:12345
PersistentKeepalive = 25
`
	if c.Name != "PIA-nl" || c.Endpoint != "198.51.100.2:12345" || c.Fallback || c.Text != want {
		t.Fatal("rendered profile did not match expected config")
	}
	for _, format := range []string{"%s", "%+v", "%#v"} {
		if strings.Contains(fmt.Sprintf(format, c), fixturePrivate) {
			t.Fatal("fmt disclosed the test key")
		}
	}
}

func TestFallbackRender(t *testing.T) {
	m := replyMap()
	delete(m, "obfuscation")
	delete(m, "server_port")
	delete(m, "dns_servers")
	reply, err := parseRegistration(bytes.NewReader(encode(t, m)), true, WGPort)
	if err != nil {
		t.Fatal(err)
	}
	if reply.obfuscation != fallbackObfuscation || reply.port != WGPort {
		t.Fatal("wrong fallback obfuscation or port")
	}
	c, err := renderConfig("nl", "192.0.2.8", "test", reply, true, Options{MTU: 1400, DNS: "1.1.1.1, 2606:4700:4700::1111"})
	if err != nil || !c.Fallback || !strings.Contains(c.Text, "DNS = 1.1.1.1, 2606:4700:4700::1111\nMTU = 1400\n") {
		t.Fatal("DNS/MTU override failed")
	}
	c, err = renderConfig("nl", "192.0.2.8", "test", reply, true, Options{})
	if err != nil || !strings.Contains(c.Text, "DNS = "+DefaultDNS+"\n") {
		t.Fatal("default DNS missing")
	}
	if ValidateOptions(Options{DNS: "1.1.1.1\nMTU=1"}) == nil {
		t.Fatal("accepted injected config setting")
	}
}

func testCertificate(t *testing.T, commonName string, san []string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: commonName},
		DNSNames:     san,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IsCA:         true, BasicConstraintsValid: true,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, pool
}

func TestLoginAndMockAWGRegistration(t *testing.T) {
	const token = "private-fixture-token+/="
	const password = "test password+$"
	login := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.ParseForm() != nil || r.Form.Get("username") != "example-user" || r.Form.Get("password") != password {
			t.Error("unexpected login request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.URL.Path == "/deny" {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, password, token)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"token": token})
	}))
	defer login.Close()

	var calls atomic.Int32
	var lastRegisteredPublic atomic.Value
	cert, roots := testCertificate(t, "pia.server.test", []string{"pia.server.test"})
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if r.Method != http.MethodGet || r.URL.Path != "/add-awg-key" || r.URL.Query().Get("pt") != token || r.TLS.ServerName != "pia.server.test" {
			t.Error("wrong registration method/path, token encoding, or TLS SNI")
		}
		pub := r.URL.Query().Get("pubkey")
		if b, err := base64.StdEncoding.Strict().DecodeString(pub); err != nil || len(b) != 32 {
			t.Error("invalid public key")
		}
		old := lastRegisteredPublic.Swap(pub)
		if old != nil && old.(string) == pub {
			t.Error("did not generate a fresh local key for the next registration attempt")
		}
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			fmt.Fprint(w, token)
			return
		}
		_ = json.NewEncoder(w).Encode(replyMap())
	}))
	target.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	target.StartTLS()
	defer target.Close()

	c, err := NewClient("")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.ca = roots
	ctx := context.Background()
	if err := c.login(ctx, login.URL, "example-user", password); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	s := server{IP: u.Hostname(), CN: "pia.server.test", Port: json.RawMessage(u.Port())}
	r := Region{ID: "nl", servers: map[string][]server{"awg": {s, s}}}
	out, err := c.Generate(ctx, r, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if out.Name != "PIA-nl" || calls.Load() != 2 || strings.Contains(out.Text, token) || strings.Contains(out.Text, password) {
		t.Fatal("registration did not retry or exposed a secret")
	}
	var privateKey string
	for _, line := range strings.Split(out.Text, "\n") {
		if strings.HasPrefix(line, "PrivateKey = ") {
			privateKey = strings.TrimPrefix(line, "PrivateKey = ")
		}
	}
	priv, err := base64.StdEncoding.Strict().DecodeString(privateKey)
	if err != nil {
		t.Fatal("invalid private key in generated profile")
	}
	decoded, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil || base64.StdEncoding.EncodeToString(decoded.PublicKey().Bytes()) != lastRegisteredPublic.Load() {
		t.Fatal("generated config's private key does not match the registered public key")
	}
	bad := s
	bad.CN = "wrong.server.test"
	_, err = c.Generate(ctx, Region{ID: "nl", servers: map[string][]server{"awg": {bad}}}, Options{})
	if err == nil || !strings.Contains(err.Error(), "verify TLS") || strings.Contains(err.Error(), token) || strings.Contains(err.Error(), "pubkey") || calls.Load() != 2 {
		t.Fatal("wrong TLS hostname was accepted or error exposed a URL")
	}
	c.ca = x509.NewCertPool()
	_, err = c.Generate(ctx, r, Options{})
	if err == nil || !strings.Contains(err.Error(), "verify TLS") || calls.Load() != 2 {
		t.Fatal("untrusted TLS root accepted")
	}
	err = c.login(ctx, login.URL+"/deny", "example-user", password)
	if err == nil || strings.Contains(err.Error(), token) || strings.Contains(err.Error(), password) {
		t.Fatal("login response secret disclosed")
	}
	_, err = c.Generate(ctx, r, Options{})
	if err == nil || !strings.Contains(err.Error(), "log in") {
		t.Fatal("old token retained after failed login")
	}
}

func TestFallbackViaHTTPProxyAndRedirectDenied(t *testing.T) {
	cert, roots := testCertificate(t, "pia.server.test", []string{"pia.server.test"})
	var calls atomic.Int32
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodGet || r.URL.Path != "/addKey" {
			t.Error("unexpected fallback request")
		}
		http.Redirect(w, r, "https://reject.invalid/redirect", http.StatusFound)
	}))
	target.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	target.StartTLS()
	defer target.Close()
	targetURL, err := url.Parse(target.URL)
	if err != nil {
		t.Fatal(err)
	}

	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != "192.0.2.17:1337" {
			t.Error("fallback must CONNECT to the catalog IP at the fixed WireGuard port")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		up, err := net.DialTimeout("tcp", targetURL.Host, time.Second)
		if err != nil {
			t.Error("mock proxy could not reach mock backend")
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer up.Close()
		h := w.(http.Hijacker)
		down, buf, err := h.Hijack()
		if err != nil {
			t.Error("mock proxy hijack failed")
			return
		}
		defer down.Close()
		_, _ = buf.WriteString("HTTP/1.1 200 Connection established\r\n\r\n")
		_ = buf.Flush()
		done := make(chan struct{})
		go func() { _, _ = io.Copy(up, buf); _ = up.Close(); close(done) }()
		_, _ = io.Copy(down, up)
		_ = down.Close()
		<-done
	}))
	defer proxy.Close()

	c, err := NewClient(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.ca = roots
	c.credentials.token = "fake-test-token"
	r := Region{ID: "test", servers: map[string][]server{"wg": {{IP: "192.0.2.17", CN: "pia.server.test", Port: json.RawMessage("6666")}}}}
	_, err = c.Generate(context.Background(), r, Options{AllowFallback: true})
	if err == nil || !strings.Contains(err.Error(), "HTTP 302") || calls.Load() != 1 {
		t.Fatal("fallback did not use the expected proxy path, or redirect was followed")
	}
}

func TestProxyValidation(t *testing.T) {
	for _, s := range []string{"https://127.0.0.1:443", "http://localhost:8888", "socks5://localhost:1080", "socks5h://[::1]:1080", ""} {
		if _, err := parseProxy(s); err != nil {
			t.Errorf("valid proxy rejected: %v", err)
		}
	}
	for _, s := range []string{"ftp://localhost:5", "foo.bar:9999", "http://localhost:65536", "http://localhost:0", "http://localhost/path", "http://localhost:bad", "http://user:SENSITIVE@noport:bad"} {
		if _, err := parseProxy(s); err == nil || strings.Contains(err.Error(), "SENSITIVE") {
			t.Error("invalid proxy accepted or secret leaked")
		}
	}
}

func TestPIASingleLabelCatalogAndTLS(t *testing.T) {
	const name = "Server-12197-7a"
	for _, tc := range []struct {
		label    string
		expected string
		san      []string
		wantOK   bool
	}{
		{"legacy exact CN", name, nil, true},
		{"legacy wrong CN", "Server-12197-7b", nil, false},
		{"correct single-label SAN", name, []string{name}, true},
		{"wrong SAN cannot be overridden by CN", name, []string{"wrong.example"}, false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			certificate, roots := testCertificate(t, name, tc.san)
			target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.TLS.ServerName != tc.expected {
					t.Error("incorrect SNI")
				}
				_ = json.NewEncoder(w).Encode(replyMap())
			}))
			target.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}}
			target.StartTLS()
			defer target.Close()
			c, err := NewClient("")
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.ca = roots
			c.credentials.token = "fake-test-token"
			u, err := url.Parse(target.URL)
			if err != nil {
				t.Fatal(err)
			}
			catalog := fmt.Sprintf(`{"regions":[{"id":"test","servers":{"awg":[{"ip":%q,"port":%s,"cn":%q}]}}]}`, u.Hostname(), u.Port(), tc.expected)
			rs, err := ParseRegions(strings.NewReader(catalog))
			if err != nil {
				t.Fatal(err)
			}
			_, err = c.Generate(context.Background(), rs[0], Options{})
			if (err == nil) != tc.wantOK {
				t.Fatalf("TLS outcome mismatch: %v", err)
			}
		})
	}
}
