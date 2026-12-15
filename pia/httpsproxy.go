// SPDX-License-Identifier: MIT

package pia

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/url"
	"time"
)

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c bufferedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

// Registration uses a pinned PIA certificate on the inner TLS layer and the
// usual public roots and proxy hostname on the outer TLS layer. Separate them
// so neither trust policy is ever accidentally applied to the wrong peer.
func httpsProxyDialer(p *url.URL) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, target string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, apiTimeout)
		defer cancel()
		proxyAddr := p.Host
		if p.Port() == "" {
			proxyAddr = net.JoinHostPort(p.Hostname(), "443")
		}

		d := tls.Dialer{Config: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: p.Hostname()}}
		conn, err := d.DialContext(ctx, network, proxyAddr)
		if err != nil {
			return nil, err
		}
		success := false
		defer func() {
			if !success {
				_ = conn.Close()
			}
		}()
		dl, _ := ctx.Deadline()
		if err := conn.SetDeadline(dl); err != nil {
			return nil, err
		}
		stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
		defer stop()
		req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: target}, Host: target, Header: make(http.Header)}
		if p.User != nil {
			password, _ := p.User.Password()
			req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(p.User.Username()+":"+password)))
		}
		if err := req.Write(conn); err != nil {
			return nil, err
		}
		reader := bufio.NewReader(conn)
		reply, err := http.ReadResponse(reader, req)
		if err != nil {
			return nil, err
		}
		if reply.StatusCode != http.StatusOK {
			return nil, errors.New("HTTPS proxy denied CONNECT")
		}
		if err := conn.SetDeadline(time.Time{}); err != nil {
			return nil, err
		}
		success = true
		return bufferedConn{conn, reader}, nil
	}
}
