// SPDX-License-Identifier: MIT

// Package pia retrieves the PIA catalog and registers locally generated VPN keys.
package pia

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	catalogURL = "https://serverlist.piaservers.net/vpninfo/servers/v7"
	tokenURL   = "https://www.privateinternetaccess.com/api/client/v2/token"
	AWGPort    = 1338
	WGPort     = 1337
	DefaultMTU = 1280
	DefaultDNS = "10.0.0.243"
	maxCatalog = 8 << 20
	maxReply   = 64 << 10
	apiTimeout = 15 * time.Second
)

// caPEM is the certificate pinned by the supplied script (PIA's ca.rsa.4096.crt).
//
//go:embed ca.rsa.4096.crt
var caPEM []byte

var obfuscationKeys = [...]string{"jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"}
var fallbackObfuscation = [9]uint32{4, 40, 70, 0, 0, 1, 2, 3, 4}
var regionID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
var certName = regexp.MustCompile(`^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

type Region struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Country string `json:"country"`
	Offline bool   `json:"offline"`
	servers map[string][]server
}

type server struct {
	IP   string          `json:"ip"`
	CN   string          `json:"cn"`
	Port json.RawMessage `json:"port"`
}

type Options struct {
	AllowFallback bool
	FallbackOnly  bool
	MTU           int
	DNS           string
}

type Config struct {
	Name     string
	Endpoint string
	Text     string // Contains the local WireGuard private key. Never log or include this in results.
	Fallback bool
}

// String keeps accidental fmt logging from printing the generated private key.
func (c Config) String() string {
	return fmt.Sprintf("%s (%s, fallback=%t)", c.Name, c.Endpoint, c.Fallback)
}

func (c Config) GoString() string { return c.String() }

type credentialState struct {
	sync.RWMutex
	token      string
	generation uint64
}

type Client struct {
	http        *http.Client
	proxy       *url.URL
	ca          *x509.CertPool
	credentials credentialState
}

func NewClient(proxy string) (*Client, error) {
	p, err := parseProxy(proxy)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("the bundled PIA CA certificate is invalid")
	}
	return &Client{http: noRedirectClient(baseTransport(p)), proxy: p, ca: roots}, nil
}

func parseProxy(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	p, err := url.Parse(raw)
	if err != nil || p.Hostname() == "" || p.Path != "" && p.Path != "/" ||
		p.RawQuery != "" || p.ForceQuery || p.Fragment != "" {
		return nil, errors.New("invalid API proxy; use http://, https://, socks5:// or socks5h://host:port")
	}
	switch p.Scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, errors.New("unsupported API proxy; use HTTP(S) or SOCKS5")
	}
	if p.Port() != "" {
		port, err := strconv.ParseUint(p.Port(), 10, 16)
		if err != nil || port == 0 {
			return nil, errors.New("invalid API proxy port")
		}
	}
	return p, nil
}

func baseTransport(proxy *url.URL) *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil // Do not silently inherit system/environment proxies.
	if proxy != nil {
		t.Proxy = http.ProxyURL(proxy)
	}
	t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	return t
}

func noRedirectClient(transport http.RoundTripper) *http.Client {
	return &http.Client{
		Transport: transport, Timeout: apiTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Close drops the token reference and shuts down idle PIA API connections.
func (c *Client) Close() {
	if c == nil {
		return
	}
	c.credentials.Lock()
	c.credentials.generation++
	c.credentials.token = ""
	c.credentials.Unlock()
	c.http.CloseIdleConnections()
}

func (c *Client) Login(ctx context.Context, username, password string) error {
	return c.login(ctx, tokenURL, username, password)
}

func (c *Client) login(ctx context.Context, endpoint, username, password string) error {
	c.credentials.Lock()
	c.credentials.generation++
	generation := c.credentials.generation
	c.credentials.token = ""
	c.credentials.Unlock()
	if strings.TrimSpace(username) == "" || password == "" {
		return errors.New("enter your PIA username and password")
	}
	form := url.Values{"username": {strings.TrimSpace(username)}, "password": {password}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return errors.New("could not prepare PIA login request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.http.Do(req)
	if err != nil {
		return apiError(ctx, "PIA login", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return errors.New("PIA denied login; check your username and password or try an API proxy if blocked")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("PIA login returned HTTP %d; try an API proxy if the endpoint is filtered", resp.StatusCode)
	}
	var reply struct {
		Token string `json:"token"`
	}
	if err := readReply(resp.Body, &reply); err != nil {
		return errors.New("PIA login did not return valid JSON; the endpoint may be filtered")
	}
	token := strings.TrimSpace(reply.Token)
	if token == "" {
		return errors.New("PIA did not issue a token; check your username and password")
	}
	c.credentials.Lock()
	defer c.credentials.Unlock()
	if c.credentials.generation != generation {
		return errors.New("PIA login was superseded")
	}
	c.credentials.token = token
	return nil
}

func (c *Client) Regions(ctx context.Context) ([]Region, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, catalogURL, nil)
	if err != nil {
		return nil, errors.New("could not prepare PIA catalog request")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, apiError(ctx, "PIA server list", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("PIA server list returned HTTP %d; try an API proxy if filtered", resp.StatusCode)
	}
	return ParseRegions(resp.Body)
}

// ParseRegions reads only the first line of the v7 catalog. Trailer lines are
// not JSON and are not used. The HTTP retrieval itself relies on TLS.
func ParseRegions(r io.Reader) ([]Region, error) {
	data, err := bufio.NewReader(io.LimitReader(r, maxCatalog+1)).ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) || len(data) > maxCatalog {
		return nil, errors.New("could not read the first line of the PIA catalog")
	}
	var wire struct {
		Regions []struct {
			Region
			Servers map[string][]server `json:"servers"`
		} `json:"regions"`
	}
	if json.Unmarshal(data, &wire) != nil || wire.Regions == nil {
		return nil, errors.New("the first line of the PIA catalog is not valid region JSON")
	}
	seen := make(map[string]bool)
	regions := make([]Region, 0, len(wire.Regions))
	for _, entry := range wire.Regions {
		r := entry.Region
		if !regionID.MatchString(r.ID) || seen[strings.ToLower(r.ID)] {
			continue
		}
		seen[strings.ToLower(r.ID)] = true
		if strings.TrimSpace(r.Name) == "" {
			r.Name = r.ID
		}
		r.servers = entry.Servers
		regions = append(regions, r)
	}
	if len(regions) == 0 {
		return nil, errors.New("PIA catalog has no valid regions")
	}
	return regions, nil
}

func ValidateOptions(o Options) error {
	if o.MTU != 0 && (o.MTU < 576 || o.MTU > 65535) {
		return errors.New("MTU must be between 576 and 65535")
	}
	if strings.TrimSpace(o.DNS) != "" {
		if _, err := validDNS(strings.Split(o.DNS, ",")); err != nil {
			return errors.New("DNS must contain comma-separated IP addresses")
		}
	}
	return nil
}

func (c *Client) Generate(ctx context.Context, region Region, options Options) (Config, error) {
	if err := ValidateOptions(options); err != nil {
		return Config{}, err
	}
	if !regionID.MatchString(region.ID) {
		return Config{}, errors.New("invalid PIA region ID")
	}
	if region.Offline {
		return Config{}, errors.New("PIA marks this region offline")
	}
	c.credentials.RLock()
	token := c.credentials.token
	c.credentials.RUnlock()
	if token == "" {
		return Config{}, errors.New("log in to PIA before generating tunnel profiles")
	}
	last := errors.New("this region has no AmneziaWG servers in the PIA catalog")
	attempts := 0
	for _, mode := range []struct {
		label    string
		fallback bool
	}{{"awg", false}, {"wg", true}} {
		if !mode.fallback && options.FallbackOnly ||
			mode.fallback && !options.AllowFallback && !options.FallbackOnly {
			continue
		}
		for _, s := range region.servers[mode.label] {
			if err := ctx.Err(); err != nil {
				return Config{}, err
			}
			attempts++
			result, err := c.register(ctx, s, mode.fallback, token, region.ID, options)
			if err == nil {
				return result, nil
			}
			last = err // The register boundary never exposes network URLs/body.
		}
	}
	if err := ctx.Err(); err != nil {
		return Config{}, err
	}
	if attempts == 0 && options.FallbackOnly {
		return Config{}, errors.New("this region has no WireGuard fallback servers in the PIA catalog")
	}
	if attempts == 0 {
		return Config{}, last
	}
	return Config{}, fmt.Errorf("PIA registration failed after %d server attempt(s): %s", attempts, last)
}

func (c *Client) register(ctx context.Context, s server, fallback bool, token, rid string, options Options) (Config, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(s.IP))
	name := strings.TrimSuffix(strings.TrimSpace(s.CN), ".")
	if err != nil || addr.Zone() != "" || addr.IsUnspecified() || addr.IsMulticast() || len(name) > 253 || !certName.MatchString(name) {
		return Config{}, errors.New("PIA catalog contains an invalid server IP or TLS hostname")
	}
	port, apiPath := WGPort, "/addKey"
	if !fallback {
		port, apiPath = parsePort(s.Port, AWGPort), "/add-awg-key"
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return Config{}, errors.New("could not generate the local X25519 key")
	}
	pub := base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
	params := url.Values{"pt": {token}, "pubkey": {pub}}
	endpoint := url.URL{Scheme: "https", Host: net.JoinHostPort(addr.String(), strconv.Itoa(port)), Path: apiPath, RawQuery: params.Encode()}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return Config{}, errors.New("could not prepare PIA key registration request")
	}

	t := baseTransport(c.proxy)
	t.TLSClientConfig = pinnedRegistrationTLS(c.ca, name)
	if c.proxy != nil && c.proxy.Scheme == "https" {
		// HTTPS proxies need their own TLS trust and hostname, not PIA's.
		t.Proxy = nil
		t.DialContext = httpsProxyDialer(c.proxy)
	}
	httpClient := noRedirectClient(t)
	defer httpClient.CloseIdleConnections()
	resp, err := httpClient.Do(req)
	if err != nil {
		return Config{}, apiError(ctx, "PIA key registration", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return Config{}, errors.New("PIA rejected key registration; log in again or check whether your network filters registration")
	}
	if resp.StatusCode != http.StatusOK {
		return Config{}, fmt.Errorf("PIA key registration returned HTTP %d", resp.StatusCode)
	}
	reply, err := parseRegistration(resp.Body, fallback, port)
	if err != nil {
		return Config{}, err
	}
	privateKey := base64.StdEncoding.EncodeToString(key.Bytes())
	return renderConfig(rid, addr.String(), privateKey, reply, fallback, options)
}

// Most errors from net/http wrap the full request URL, which can include the
// PIA token or a proxy credential. Never bubble or log that error verbatim.
func apiError(ctx context.Context, action string, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var cert *tls.CertificateVerificationError
	if errors.As(err, &cert) {
		return fmt.Errorf("%s could not verify TLS; check the clock and try a trusted API proxy if filtered", action)
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return fmt.Errorf("%s timed out; check the network or try an API proxy", action)
	}
	return fmt.Errorf("%s could not reach the server; check the network or try an API proxy", action)
}

func readReply(r io.Reader, dst any) error {
	data, err := io.ReadAll(io.LimitReader(r, maxReply+1))
	if err != nil || len(data) > maxReply {
		return errors.New("unable to read PIA response")
	}
	return json.Unmarshal(data, dst)
}

func parseUint(raw json.RawMessage, size int) (uint64, error) {
	s := string(raw)
	if strings.HasPrefix(s, `"`) {
		if json.Unmarshal(raw, &s) != nil {
			return 0, errors.New("not an integer")
		}
	}
	return strconv.ParseUint(strings.TrimSpace(s), 10, size)
}

func parsePort(raw json.RawMessage, defaultPort int) int {
	n, err := parseUint(raw, 16)
	if err != nil || n == 0 {
		return defaultPort
	}
	return int(n)
}

func validDNS(values []string) ([]string, error) {
	var result []string
	for _, value := range values {
		ip, err := netip.ParseAddr(strings.TrimSpace(value))
		if err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() {
			return nil, errors.New("invalid DNS address")
		}
		result = append(result, ip.String())
	}
	return result, nil
}

type registration struct {
	serverKey   string
	peerIP      string
	port        int
	dns         []string
	obfuscation [9]uint32
}

func parseRegistration(body io.Reader, fallback bool, port int) (registration, error) {
	var r registration
	var payload struct {
		Status      string                     `json:"status"`
		ServerKey   string                     `json:"server_key"`
		PeerIP      string                     `json:"peer_ip"`
		ServerPort  json.RawMessage            `json:"server_port"`
		DNS         []string                   `json:"dns_servers"`
		Obfuscation map[string]json.RawMessage `json:"obfuscation"`
	}
	if readReply(body, &payload) != nil {
		return r, errors.New("PIA key registration returned invalid JSON")
	}
	if payload.Status != "OK" {
		return r, errors.New("PIA key registration did not return OK")
	}
	serverKey := strings.TrimSpace(payload.ServerKey)
	key, err := base64.StdEncoding.Strict().DecodeString(serverKey)
	if err != nil || len(key) != 32 || serverKey != base64.StdEncoding.EncodeToString(key) || allZero(key) {
		return r, errors.New("PIA registration returned an invalid VPN public key")
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(strings.SplitN(payload.PeerIP, "/", 2)[0]))
	if err != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() {
		return r, errors.New("PIA registration returned an invalid IPv4 tunnel address")
	}
	dns, err := validDNS(payload.DNS)
	if err != nil {
		return r, errors.New("PIA registration returned an invalid DNS address")
	}

	ob := fallbackObfuscation
	if !fallback {
		for i, param := range obfuscationKeys {
			raw, found := payload.Obfuscation[param]
			if !found {
				return r, fmt.Errorf("PIA registration omitted AmneziaWG parameter %s", param)
			}
			n, err := parseUint(raw, 32)
			if err != nil || i >= 5 && n < 5 || i < 5 && n > 65535 {
				return r, fmt.Errorf("PIA registration returned an invalid AmneziaWG parameter %s", param)
			}
			ob[i] = uint32(n)
		}
		if ob[1] > ob[2] {
			return r, errors.New("PIA registration returned an invalid AmneziaWG junk packet range")
		}
		seen := make(map[uint32]bool, 4)
		for _, h := range ob[5:] {
			if seen[h] {
				return r, errors.New("PIA registration returned overlapping AmneziaWG headers")
			}
			seen[h] = true
		}
	}
	return registration{serverKey, ip.String(), parsePort(payload.ServerPort, port), dns, ob}, nil
}

func allZero(buf []byte) bool {
	var b byte
	for _, x := range buf {
		b |= x
	}
	return b == 0
}

func renderConfig(id, ip, privateKey string, r registration, fallback bool, options Options) (Config, error) {
	mtu := options.MTU
	if mtu == 0 {
		mtu = DefaultMTU
	}
	dns := r.dns
	if strings.TrimSpace(options.DNS) != "" {
		var err error
		dns, err = validDNS(strings.Split(options.DNS, ","))
		if err != nil {
			return Config{}, err
		}
	}
	if len(dns) == 0 {
		dns = []string{DefaultDNS}
	}
	ep := net.JoinHostPort(ip, strconv.Itoa(r.port))
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nAddress = %s/32\nDNS = %s\nMTU = %d\n", privateKey, r.peerIP, strings.Join(dns, ", "), mtu)
	for i, name := range []string{"Jc", "Jmin", "Jmax", "S1", "S2", "H1", "H2", "H3", "H4"} {
		fmt.Fprintf(&b, "%s = %d\n", name, r.obfuscation[i])
	}
	fmt.Fprintf(&b, "\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = %s\nPersistentKeepalive = 25\n", r.serverKey, ep)
	return Config{Name: "PIA-" + id, Endpoint: ep, Text: b.String(), Fallback: fallback}, nil
}
