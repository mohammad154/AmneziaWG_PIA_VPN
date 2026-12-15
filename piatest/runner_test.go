package piatest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

type fakeTunnel struct {
	active                                                   string
	events                                                   []string
	startFailure, handshakeFailure, stopFailure, dialFailure map[string]bool
	cancelHandshake                                          context.CancelFunc
}

func (f *fakeTunnel) Ready(ctx context.Context) error {
	if f.active != "" {
		return errors.New("busy")
	}
	return ctx.Err()
}
func (f *fakeTunnel) Start(ctx context.Context, t Target) (bool, error) {
	if err := f.Ready(ctx); err != nil {
		return false, err
	}
	f.active = t.Name
	f.events = append(f.events, "start "+t.Name)
	if f.startFailure[t.Name] {
		return true, errors.New("partial install")
	}
	return true, nil
}
func (f *fakeTunnel) AwaitHandshake(ctx context.Context, t Target, started time.Time) error {
	f.events = append(f.events, "handshake "+t.Name)
	if f.cancelHandshake != nil {
		f.cancelHandshake()
		return ctx.Err()
	}
	if t.Name != f.active || started.IsZero() || f.handshakeFailure[t.Name] {
		return errors.New("no handshake")
	}
	return nil
}
func (f *fakeTunnel) DialContext(_ context.Context, t Target) (socketDialer, error) {
	f.events = append(f.events, "bound dialer "+t.Name)
	if f.active != t.Name || f.dialFailure[t.Name] {
		return nil, errors.New("no tunnel route")
	}
	return fakeDial, nil
}
func fakeDial(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("test dial not implemented")
}
func (f *fakeTunnel) Stop(ctx context.Context, t Target) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("cleanup received cancelled context: %w", err)
	}
	f.events = append(f.events, "stop "+t.Name)
	if f.active != t.Name || f.stopFailure[t.Name] {
		return errors.New("stop failed")
	}
	f.active = ""
	return nil
}

type fakeProbe struct {
	ping  float64
	count int
}

func (f *fakeProbe) Probe(_ context.Context, _ netip.AddrPort) (float64, float64, bool) {
	f.count++
	if f.ping < 0 {
		return f.ping, 100, true
	}
	return f.ping, 0, true
}

var targets = []Target{
	{Name: "A", Region: "سمت", Endpoint: "192.0.2.20:1338"},
	{Name: "B", Region: "second", Endpoint: "192.0.2.21:1338"},
}

func testRunner(f *fakeTunnel, p *fakeProbe) *Runner {
	r := NewRunner(f, p)
	r.check = func(_ context.Context, d socketDialer, url string) (time.Duration, error) {
		if d == nil || !strings.HasPrefix(url, "https://") {
			return 0, errors.New("missing route or URL")
		}
		f.events = append(f.events, "HTTP "+f.active)
		return 120 * time.Millisecond, nil
	}
	r.speed = func(_ context.Context, d socketDialer, method, url string, size int64) (float64, error) {
		if d == nil || size <= 0 || (method == http.MethodGet && !strings.Contains(url, "bytes=25000000")) {
			return 0, errors.New("invalid speed fixture")
		}
		f.events = append(f.events, method+" "+f.active)
		return 25, nil
	}
	return r
}

func TestSequentialUnderPingLoss(t *testing.T) {
	f := &fakeTunnel{handshakeFailure: map[string]bool{"A": true}}
	p := &fakeProbe{ping: -1}
	var progress []string
	out, err := testRunner(f, p).Run(context.Background(), targets, DefaultSettings(), func(r Result) { progress = append(progress, r.Target.Name) })
	if err != nil || !reflect.DeepEqual(progress, []string{"A", "B"}) || p.count != 2 {
		t.Fatalf("out=%v progress=%v count=%d err=%v", out, progress, p.count, err)
	}
	if out[0].Handshake || out[0].Working || out[0].TTFBMS != -1 {
		t.Fatalf("failed target passed: %+v", out[0])
	}
	b := out[1]
	if b.Status != "PASS" || !b.Handshake || !b.Working || !b.UDPProbeSent || b.TTFBMS != 120 || b.DownloadMbps != 25 || b.UploadMbps != 25 || b.LossPercent != 100 {
		t.Fatalf("working target: %+v", b)
	}
	want := []string{"start A", "handshake A", "stop A", "start B", "handshake B", "bound dialer B", "HTTP B", "bound dialer B", "GET B", "bound dialer B", "POST B", "stop B"}
	if !reflect.DeepEqual(f.events, want) {
		t.Fatalf("events=%v", f.events)
	}
}

func TestStopOnCancelledHandshake(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := &fakeTunnel{cancelHandshake: cancel}
	res, err := testRunner(f, &fakeProbe{ping: 10}).Run(ctx, targets, DefaultSettings(), nil)
	if !errors.Is(err, context.Canceled) || len(res) != 1 || f.active != "" || !reflect.DeepEqual(f.events, []string{"start A", "handshake A", "stop A"}) {
		t.Fatalf("res=%v events=%v live=%q err=%v", res, f.events, f.active, err)
	}
}

func TestStartupFailureCleansOwnedTunnel(t *testing.T) {
	f := &fakeTunnel{startFailure: map[string]bool{"A": true}}
	res, err := testRunner(f, &fakeProbe{ping: 10}).Run(context.Background(), targets, DefaultSettings(), nil)
	if err != nil || len(res) != 2 || res[0].Working || !res[1].Working || !reflect.DeepEqual(f.events[:3], []string{"start A", "stop A", "start B"}) {
		t.Fatalf("res=%v events=%v err=%v", res, f.events, err)
	}
}

func TestStopFailureAbortsAndReports(t *testing.T) {
	f := &fakeTunnel{stopFailure: map[string]bool{"A": true}}
	out, err := testRunner(f, &fakeProbe{ping: 10}).Run(context.Background(), targets, DefaultSettings(), nil)
	if err == nil || len(out) != 1 || !strings.Contains(out[0].Status, "Stop failed") || f.active != "A" {
		t.Fatalf("out=%v events=%v err=%v", out, f.events, err)
	}
}

func TestNoRouteNeverUsesNormalHTTP(t *testing.T) {
	f := &fakeTunnel{dialFailure: map[string]bool{"A": true}}
	out, err := testRunner(f, &fakeProbe{ping: 1}).Run(context.Background(), targets[:1], DefaultSettings(), nil)
	if err != nil || out[0].Working || !out[0].Handshake || !reflect.DeepEqual(f.events, []string{"start A", "handshake A", "bound dialer A", "stop A"}) {
		t.Fatalf("out=%v events=%v err=%v", out, f.events, err)
	}
}

func TestOptionalNoHandshakeAfterPingLoss(t *testing.T) {
	f := &fakeTunnel{}
	s := DefaultSettings()
	s.TryAfterPingFailure = false
	out, err := testRunner(f, &fakeProbe{ping: -1}).Run(context.Background(), targets, s, nil)
	if err != nil || len(out) != 2 || len(f.events) != 0 || !strings.HasPrefix(out[0].Status, "Skipped") {
		t.Fatalf("out=%v events=%v err=%v", out, f.events, err)
	}
}

func TestSpeedNotRequiredForWorking(t *testing.T) {
	f := &fakeTunnel{}
	r := testRunner(f, &fakeProbe{ping: 1})
	r.speed = func(context.Context, socketDialer, string, string, int64) (float64, error) {
		return 0, errors.New("speed service unavailable")
	}
	out, err := r.Run(context.Background(), targets[:1], DefaultSettings(), nil)
	if err != nil || len(out) != 1 || !out[0].Working || out[0].Status != "PASS (speed unmeasured)" || out[0].DownloadMbps != -1 || out[0].UploadMbps != -1 {
		t.Fatalf("out=%v err=%v", out, err)
	}
}

func TestExistingTunnelNotTouched(t *testing.T) {
	f := &fakeTunnel{active: "personal"}
	probe := &fakeProbe{ping: 10}
	_, err := testRunner(f, probe).Run(context.Background(), targets, DefaultSettings(), nil)
	if err == nil || probe.count != 0 || len(f.events) != 0 || f.active != "personal" {
		t.Fatalf("events=%v err=%v", f.events, err)
	}
}

func TestTargetAndSettingsValidateBeforeProbe(t *testing.T) {
	f := &fakeTunnel{}
	probe := &fakeProbe{ping: 10}
	r := testRunner(f, probe)
	invalid := append(append([]Target(nil), targets...), Target{Name: "bad", Endpoint: "example.com:1338"})
	_, err := r.Run(context.Background(), invalid, DefaultSettings(), nil)
	if err == nil || probe.count != 0 {
		t.Fatalf("count=%d err=%v", probe.count, err)
	}
	for _, raw := range []string{"http://example.org/", "https://secrets@example.org/", "https://example.org/bad#fragment", "://"} {
		s := DefaultSettings()
		s.CheckURL = raw
		if s.Validate() == nil {
			t.Fatalf("accepted URL %s", raw)
		}
	}
}

func TestHTTPReplyAndByteAccounting(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/check":
			w.WriteHeader(http.StatusNoContent)
		case "/redirect":
			http.Redirect(w, r, "/check", http.StatusTemporaryRedirect)
		case "/upload":
			if n, err := io.Copy(io.Discard, r.Body); err != nil || n != 512 {
				http.Error(w, "wrong length", http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			_, _ = w.Write(make([]byte, 1024))
		}
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dial := (&net.Dialer{}).DialContext
	if got, err := checkHTTP(ctx, dial, server.URL+"/check"); err != nil || got <= 0 {
		t.Fatalf("TTFB=%s err=%v", got, err)
	}
	if _, err := checkHTTP(ctx, dial, server.URL+"/redirect"); err == nil {
		t.Fatal("followed redirect")
	}
	if got, err := speedHTTP(ctx, dial, http.MethodGet, server.URL, 1024); err != nil || got <= 0 {
		t.Fatalf("get=%v err=%v", got, err)
	}
	if got, err := speedHTTP(ctx, dial, http.MethodPost, server.URL+"/upload", 512); err != nil || got <= 0 {
		t.Fatalf("post=%v err=%v", got, err)
	}
	if _, err := speedHTTP(ctx, dial, http.MethodGet, server.URL, 1025); err == nil {
		t.Fatal("accepted short download")
	}
}
