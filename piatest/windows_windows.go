package piatest

import (
	"context"
	"encoding/binary"
	"errors"
	"math/bits"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/amnezia-vpn/amneziawg-windows-client/manager"
	"github.com/amnezia-vpn/amneziawg-windows/v3/conf"
	"golang.org/x/sys/windows"
)

type WindowsController struct{}

func NewWindowsController() *WindowsController { return &WindowsController{} }

func (w *WindowsController) Ready(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	state, err := manager.IPCClientGlobalState()
	if err != nil {
		return errors.New("could not read the AmneziaWG manager state")
	}
	if state != manager.TunnelStopped {
		return errors.New("disconnect any active AmneziaWG tunnel before testing")
	}
	return ctx.Err()
}

func (w *WindowsController) Start(ctx context.Context, target Target) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	t := &manager.Tunnel{Name: target.Name}
	return t.StartFinder(target.Endpoint)
}

// Connect starts an explicit selection without leaving an exclusive test claim.
func (w *WindowsController) Connect(ctx context.Context, name string) error {
	if err := w.Ready(ctx); err != nil {
		return err
	}
	t := &manager.Tunnel{Name: name}
	return t.Start()
}

func sleepStep(ctx context.Context, wait time.Duration) error {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (w *WindowsController) AwaitHandshake(ctx context.Context, target Target, started time.Time) error {
	t := &manager.Tunnel{Name: target.Name}
	triggered := false
	for ctx.Err() == nil {
		state, err := t.State()
		if err == nil && state == manager.TunnelStarted {
			cfg, err := t.RuntimeConfig()
			if err == nil {
				for _, peer := range cfg.Peers {
					when := time.Unix(0, int64(peer.LastHandshakeTime))
					if !peer.LastHandshakeTime.IsEmpty() && !when.Before(started) && !when.After(time.Now().Add(time.Second)) {
						return ctx.Err()
					}
				}
				if !triggered {
					// A locally bound datagram toward the configured tunnel DNS
					// primes WireGuard's outgoing queue without using normal DNS.
					if b, err := interfaceBinding(cfg); err == nil {
						probeCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
						conn, err := b.dialIP(probeCtx, "udp4", net.JoinHostPort(b.dns[0], "53"))
						if err == nil {
							if deadline, ok := probeCtx.Deadline(); ok {
								_ = conn.SetWriteDeadline(deadline)
							}
							// DNS header with question count zero: no hostname or user data.
							_, err = conn.Write(make([]byte, 12))
							triggered = err == nil
							_ = conn.Close()
						}
						cancel()
					}
				}
			}
		}
		if err := sleepStep(ctx, 200*time.Millisecond); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (w *WindowsController) Stop(ctx context.Context, target Target) error {
	t := &manager.Tunnel{Name: target.Name}
	if err := t.Stop(); err != nil {
		state, stateErr := t.State()
		if stateErr != nil || state != manager.TunnelStopped {
			return errors.New("AmneziaWG manager could not stop test tunnel")
		}
	}
	// SCM may mark a running service for deletion before its adapter is gone.
	// Both the service and adapter must be inactive before the next candidate.
	for ctx.Err() == nil {
		state, err := t.State()
		ifaces, iferr := net.Interfaces()
		if err == nil && state == manager.TunnelStopped && iferr == nil {
			up := false
			for _, iface := range ifaces {
				if strings.EqualFold(iface.Name, target.Name) && iface.Flags&net.FlagUp != 0 {
					up = true
					break
				}
			}
			if !up && t.FinishFinder() == nil {
				return nil
			}
		}
		if err := sleepStep(ctx, 200*time.Millisecond); err != nil {
			return err
		}
	}
	return ctx.Err()
}

type binding struct {
	idx    uint32
	source net.IP
	dns    []string
}

func interfaceBinding(cfg conf.Config) (binding, error) {
	iface, err := net.InterfaceByName(cfg.Name)
	if err != nil {
		all, listErr := net.Interfaces()
		if listErr != nil {
			return binding{}, listErr
		}
		for i := range all {
			if strings.EqualFold(all[i].Name, cfg.Name) {
				iface = &all[i]
				break
			}
		}
	}
	if iface == nil || iface.Index == 0 || iface.Flags&net.FlagUp == 0 {
		return binding{}, errors.New("the test tunnel adapter is not up")
	}
	addresses, err := iface.Addrs()
	if err != nil {
		return binding{}, err
	}
	var source net.IP
	for _, configured := range cfg.Interface.Addresses {
		v4 := configured.IP.To4()
		if v4 == nil {
			continue
		}
		for _, a := range addresses {
			if addr, ok := a.(*net.IPNet); ok && v4.Equal(addr.IP) {
				source = v4
				break
			}
		}
		if source != nil {
			break
		}
	}
	if source == nil {
		return binding{}, errors.New("the test tunnel IPv4 address is not installed")
	}
	var dns []string
	for _, d := range cfg.Interface.DNS {
		if v4 := d.To4(); v4 != nil && !v4.IsUnspecified() && !v4.IsLoopback() {
			dns = append(dns, v4.String())
		}
	}
	if len(dns) == 0 {
		return binding{}, errors.New("the test tunnel has no IPv4 DNS server")
	}
	return binding{idx: uint32(iface.Index), source: source, dns: dns}, nil
}

func (b binding) dialIP(ctx context.Context, network, address string) (net.Conn, error) {
	target, err := netip.ParseAddrPort(address)
	if err != nil || !target.Addr().Is4() || target.Addr().IsLoopback() || target.Addr().IsUnspecified() {
		return nil, errors.New("invalid through-tunnel IPv4 destination")
	}
	// IP_UNICAST_IF constrains egress by interface index. A local address alone
	// is insufficient on hosts with weak-host send enabled.
	const ipUnicastIf = 31
	d := net.Dialer{ControlContext: func(_ context.Context, _, _ string, c syscall.RawConn) error {
		var sockErr error
		err := c.Control(func(fd uintptr) {
			sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIf, int(bits.ReverseBytes32(b.idx)))
		})
		if err != nil {
			return err
		}
		return sockErr
	}}
	switch network {
	case "udp4":
		d.LocalAddr = &net.UDPAddr{IP: b.source}
	case "tcp4":
		d.LocalAddr = &net.TCPAddr{IP: b.source}
	default:
		return nil, errors.New("test supports only IPv4 TCP and UDP")
	}
	return d.DialContext(ctx, network, address)
}

func (w *WindowsController) DialContext(ctx context.Context, target Target) (socketDialer, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	t := &manager.Tunnel{Name: target.Name}
	cfg, err := t.RuntimeConfig()
	if err != nil {
		return nil, err
	}
	b, err := interfaceBinding(cfg)
	if err != nil {
		return nil, err
	}
	resolver := &net.Resolver{
		PreferGo:     true,
		StrictErrors: true,
		Dial: func(dnsCtx context.Context, network, _ string) (net.Conn, error) {
			proto := "udp4"
			if strings.HasPrefix(network, "tcp") {
				proto = "tcp4"
			}
			return b.dialIP(dnsCtx, proto, net.JoinHostPort(b.dns[0], "53"))
		},
	}
	return func(dialCtx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" && network != "tcp4" {
			return nil, errors.New("test HTTP requires IPv4 TCP")
		}
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		if literal, err := netip.ParseAddr(host); err == nil {
			return b.dialIP(dialCtx, "tcp4", net.JoinHostPort(literal.String(), port))
		}
		ip, err := resolver.LookupNetIP(dialCtx, "ip4", strings.TrimSuffix(host, ".")+".")
		if err != nil {
			return nil, err
		}
		for _, addr := range ip {
			conn, err := b.dialIP(dialCtx, "tcp4", net.JoinHostPort(addr.String(), port))
			if err == nil {
				return conn, nil
			}
			if dialCtx.Err() != nil {
				return nil, dialCtx.Err()
			}
		}
		return nil, errors.New("could not connect to the test URL through the selected tunnel")
	}, nil
}

type windowsProber struct{}

func NewWindowsProber() Prober { return windowsProber{} }

var (
	ipHelper  = windows.NewLazySystemDLL("iphlpapi.dll")
	icmpOpen  = ipHelper.NewProc("IcmpCreateFile")
	icmpEcho  = ipHelper.NewProc("IcmpSendEcho")
	icmpClose = ipHelper.NewProc("IcmpCloseHandle")
)

func (windowsProber) Probe(ctx context.Context, addr netip.AddrPort) (float64, float64, bool) {
	var sent bool
	var pingMS, loss float64 = -1, -1
	// A WG/AWG endpoint need not answer malformed datagrams; this confirms
	// only a successful local send and never determines tunnel reachability.
	dialer := net.Dialer{}
	if conn, err := dialer.DialContext(ctx, "udp4", addr.String()); err == nil {
		if deadline, ok := ctx.Deadline(); ok {
			_ = conn.SetWriteDeadline(deadline)
		}
		n, err := conn.Write([]byte{0, 0, 0, 0})
		sent = err == nil && n == 4
		_ = conn.Close()
	}
	if icmpOpen.Find() != nil || icmpEcho.Find() != nil || icmpClose.Find() != nil {
		return pingMS, loss, sent
	}
	handle, _, _ := icmpOpen.Call()
	if handle == 0 || handle == ^uintptr(0) {
		return pingMS, loss, sent
	}
	defer icmpClose.Call(handle)
	var successful, total int
	ip := addr.Addr().As4()
	payload := [16]byte{0x50, 0x49, 0x41}
	for i := 0; i < 3 && ctx.Err() == nil; i++ {
		timeout := time.Second
		if deadline, ok := ctx.Deadline(); ok {
			timeout = time.Until(deadline) / time.Duration(3-i)
		}
		if timeout <= 0 {
			break
		}
		if timeout < time.Millisecond {
			timeout = time.Millisecond
		}
		var reply [256]byte
		count, _, _ := icmpEcho.Call(handle, uintptr(binary.LittleEndian.Uint32(ip[:])), uintptr(unsafe.Pointer(&payload[0])), uintptr(len(payload)), 0, uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)), uintptr(timeout/time.Millisecond))
		runtime.KeepAlive(payload)
		runtime.KeepAlive(reply)
		// ICMP_ECHO_REPLY starts with Address, Status and RoundTripTime, each a DWORD.
		if count != 0 && binary.LittleEndian.Uint32(reply[4:8]) == 0 {
			successful++
			total += int(binary.LittleEndian.Uint32(reply[8:12]))
		}
	}
	loss = float64(3-successful) * 100 / 3
	if successful > 0 {
		pingMS = float64(total) / float64(successful)
	}
	return pingMS, loss, sent
}
