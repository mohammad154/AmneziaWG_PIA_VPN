package piatest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Target struct {
	Name, Region, Endpoint string
}

type Settings struct {
	HandshakeTimeout, ProbeTimeout, HTTPTimeout, SpeedTimeout time.Duration
	TryAfterPingFailure                                       bool
	CheckURL, DownloadURL, UploadURL                          string
	DownloadBytes, UploadBytes                                int64
}

func DefaultSettings() Settings {
	return Settings{
		HandshakeTimeout:    10 * time.Second,
		ProbeTimeout:        3 * time.Second,
		HTTPTimeout:         10 * time.Second,
		SpeedTimeout:        30 * time.Second,
		TryAfterPingFailure: true,
		CheckURL:            "https://www.gstatic.com/generate_204",
		DownloadURL:         "https://speed.cloudflare.com/__down?bytes={bytes}",
		UploadURL:           "https://speed.cloudflare.com/__up",
		DownloadBytes:       25_000_000,
		UploadBytes:         5_000_000,
	}
}

func checkedURL(raw string, size int64) (string, error) {
	raw = strings.ReplaceAll(raw, "{bytes}", strconv.FormatInt(size, 10))
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return "", errors.New("test URLs must use HTTPS and have no embedded credentials or fragment")
	}
	return u.String(), nil
}

func (s Settings) Validate() error {
	if s.HandshakeTimeout <= 0 || s.ProbeTimeout <= 0 || s.HTTPTimeout <= 0 || s.SpeedTimeout <= 0 {
		return errors.New("test timeouts must be positive")
	}
	if s.HandshakeTimeout > 10*time.Minute || s.ProbeTimeout > time.Minute || s.HTTPTimeout > 10*time.Minute || s.SpeedTimeout > 10*time.Minute {
		return errors.New("test timeout is outside the supported range")
	}
	if s.DownloadBytes <= 0 || s.UploadBytes <= 0 || s.DownloadBytes > 1_000_000_000 || s.UploadBytes > 1_000_000_000 {
		return errors.New("speed-test sizes must be from 1 to 1,000,000,000 bytes")
	}
	for _, item := range []struct {
		raw  string
		size int64
	}{{s.CheckURL, 0}, {s.DownloadURL, s.DownloadBytes}, {s.UploadURL, s.UploadBytes}} {
		if _, err := checkedURL(item.raw, item.size); err != nil {
			return err
		}
	}
	return nil
}

type Result struct {
	Target                           Target
	PingMS, LossPercent              float64
	UDPProbeSent                     bool
	Handshake                        bool
	TTFBMS, DownloadMbps, UploadMbps float64
	Status                           string
	Working                          bool
}

// Tunnel abstracts the installed tunnel manager. Start's boolean is true when the
// caller owns the activation and must attempt Stop even if Start returns an error.
type Tunnel interface {
	Ready(context.Context) error
	Start(context.Context, Target) (owned bool, err error)
	AwaitHandshake(context.Context, Target, time.Time) error
	DialContext(context.Context, Target) (func(context.Context, string, string) (net.Conn, error), error)
	Stop(context.Context, Target) error
}

type Prober interface {
	Probe(ctx context.Context, addr netip.AddrPort) (pingMS, lossPercent float64, udpSent bool)
}

type Runner struct {
	check      func(context.Context, socketDialer, string) (time.Duration, error)
	speed      func(context.Context, socketDialer, string, string, int64) (float64, error)
	controller Tunnel
	prober     Prober
	mu         sync.Mutex
}

func NewRunner(t Tunnel, p Prober) *Runner {
	return &Runner{controller: t, prober: p, check: checkHTTP, speed: speedHTTP}
}

func withTimeout(ctx context.Context, timeout time.Duration, f func(context.Context) error) error {
	step, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return f(step)
}

func (r *Runner) Run(ctx context.Context, targets []Target, s Settings, report func(Result)) ([]Result, error) {
	if !r.mu.TryLock() {
		return nil, errors.New("a test is already running")
	}
	defer r.mu.Unlock()
	if r.controller == nil || r.prober == nil {
		return nil, errors.New("test runner is not initialized")
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	// Validate all destinations before any tunnel or network action.
	peers := make([]netip.AddrPort, len(targets))
	for i, t := range targets {
		p, err := netip.ParseAddrPort(t.Endpoint)
		if err != nil || !p.Addr().Is4() || p.Port() == 0 || t.Name == "" {
			return nil, fmt.Errorf("target %d has an invalid IPv4 provider endpoint or empty tunnel name", i+1)
		}
		peers[i] = p
	}
	if len(targets) == 0 {
		return nil, nil
	}
	if err := r.controller.Ready(ctx); err != nil {
		return nil, err
	}
	results := make([]Result, 0, len(targets))
	for i, t := range targets {
		if err := ctx.Err(); err != nil {
			return results, err
		}
		result, err := r.runOne(ctx, t, peers[i], s)
		results = append(results, result)
		if report != nil {
			report(result)
		}
		if err != nil {
			return results, err
		}
	}
	return results, ctx.Err()
}

func (r *Runner) runOne(ctx context.Context, t Target, peer netip.AddrPort, s Settings) (result Result, fatal error) {
	result = Result{Target: t, PingMS: -1, LossPercent: -1, TTFBMS: -1, DownloadMbps: -1, UploadMbps: -1}
	if err := r.controller.Ready(ctx); err != nil {
		result.Status = "Another tunnel is active or tunnel state is unavailable"
		return result, err
	}
	_ = withTimeout(ctx, s.ProbeTimeout, func(step context.Context) error {
		result.PingMS, result.LossPercent, result.UDPProbeSent = r.prober.Probe(step, peer)
		return nil
	})
	if ctx.Err() != nil {
		result.Status = "Cancelled"
		return result, ctx.Err()
	}
	if result.PingMS < 0 && !s.TryAfterPingFailure {
		result.Status = "Skipped: no ICMP reply"
		return result, nil
	}

	handCtx, cancelHand := context.WithTimeout(ctx, s.HandshakeTimeout)
	defer cancelHand()
	startedAt := time.Now()
	owned, err := r.controller.Start(handCtx, t)
	if owned {
		defer func() {
			stopCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if err := r.controller.Stop(stopCtx, t); err != nil {
				result.Status = "Stop failed; testing halted"
				fatal = errors.New("test tunnel could not be confirmed stopped; check the Tunnels tab before continuing")
			}
		}()
	}
	if err != nil {
		result.Status = "Tunnel start failed"
		if ctx.Err() != nil {
			result.Status = "Cancelled"
			return result, ctx.Err()
		}
		return result, nil
	}
	if err := r.controller.AwaitHandshake(handCtx, t, startedAt); err != nil {
		result.Status = "No fresh handshake"
		if ctx.Err() != nil {
			result.Status = "Cancelled"
			return result, ctx.Err()
		}
		return result, nil
	}
	result.Handshake = true
	cancelHand()

	// Each phase gets an independent transport; no proxy, redirects, or pool
	// may silently choose a different route. The controller supplies the only dialer.
	checkURL, _ := checkedURL(s.CheckURL, 0)
	downloadURL, _ := checkedURL(s.DownloadURL, s.DownloadBytes)
	uploadURL, _ := checkedURL(s.UploadURL, s.UploadBytes)
	if err := withTimeout(ctx, s.HTTPTimeout, func(step context.Context) error {
		dial, err := r.controller.DialContext(step, t)
		if err != nil {
			return err
		}
		ttfb, err := r.check(step, dial, checkURL)
		if err == nil {
			result.TTFBMS = float64(ttfb) / float64(time.Millisecond)
		}
		return err
	}); err != nil {
		result.Status = "Through-tunnel HTTP check failed"
		if ctx.Err() != nil {
			result.Status = "Cancelled"
			return result, ctx.Err()
		}
		return result, nil
	}
	result.Working = true
	downloadOK := withTimeout(ctx, s.SpeedTimeout, func(step context.Context) error {
		dial, err := r.controller.DialContext(step, t)
		if err != nil {
			return err
		}
		mbps, err := r.speed(step, dial, http.MethodGet, downloadURL, s.DownloadBytes)
		if err == nil {
			result.DownloadMbps = mbps
		}
		return err
	}) == nil
	if ctx.Err() != nil {
		result.Status = "Cancelled after connectivity passed"
		return result, ctx.Err()
	}
	uploadOK := withTimeout(ctx, s.SpeedTimeout, func(step context.Context) error {
		dial, err := r.controller.DialContext(step, t)
		if err != nil {
			return err
		}
		mbps, err := r.speed(step, dial, http.MethodPost, uploadURL, s.UploadBytes)
		if err == nil {
			result.UploadMbps = mbps
		}
		return err
	}) == nil
	if ctx.Err() != nil {
		result.Status = "Cancelled after connectivity passed"
		return result, ctx.Err()
	}
	switch {
	case downloadOK && uploadOK:
		result.Status = "PASS"
	case downloadOK:
		result.Status = "PASS (upload unmeasured)"
	case uploadOK:
		result.Status = "PASS (download unmeasured)"
	default:
		result.Status = "PASS (speed unmeasured)"
	}
	return result, nil
}

type socketDialer = func(context.Context, string, string) (net.Conn, error)

func testClient(dial socketDialer) (*http.Client, func()) {
	tr := &http.Transport{DialContext: dial, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 64 << 10}
	return &http.Client{
		Transport:     tr,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}, tr.CloseIdleConnections
}

func checkHTTP(ctx context.Context, dial socketDialer, endpoint string) (time.Duration, error) {
	client, closeClient := testClient(dial)
	defer closeClient()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, err
	}
	start := time.Now()
	// Do() returns after headers; httptrace captures receipt of the first byte,
	// even when the server delays the remaining headers.
	var firstByte time.Time
	trace := &httptrace.ClientTrace{GotFirstResponseByte: func() { firstByte = time.Now() }}
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
	res, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode > 299 || firstByte.IsZero() {
		return 0, errors.New("unexpected check response")
	}
	return firstByte.Sub(start), nil
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) { clear(p); return len(p), nil }

type countedReader struct {
	reader io.Reader
	count  int64
}

func (r *countedReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	r.count += int64(n)
	return n, err
}

func speedHTTP(ctx context.Context, dial socketDialer, method, endpoint string, size int64) (float64, error) {
	client, closeClient := testClient(dial)
	defer closeClient()
	var body io.Reader
	var sent *countedReader
	if method == http.MethodPost {
		sent = &countedReader{reader: io.LimitReader(zeroReader{}, size)}
		body = sent
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return 0, err
	}
	if method == http.MethodPost {
		req.ContentLength = size
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	var written chan error
	if method == http.MethodPost {
		written = make(chan error, 1)
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
			WroteRequest: func(info httptrace.WroteRequestInfo) {
				select {
				case written <- info.Err:
				default:
				}
			},
		}))
	}
	start := time.Now()
	res, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return 0, errors.New("unexpected speed response")
	}
	if sent == nil {
		if _, err := io.CopyN(io.Discard, res.Body, size); err != nil {
			return 0, err
		}
	} else {
		// net/http may return an early response while its body writer is still
		// running. Close completion is not implicit; WroteRequest confirms it.
		select {
		case err := <-written:
			if err != nil || sent.count != size {
				return 0, errors.New("upload did not complete")
			}
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
	return float64(size) * 8 / time.Since(start).Seconds() / 1e6, nil
}
