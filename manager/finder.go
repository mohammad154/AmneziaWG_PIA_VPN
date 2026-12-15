package manager

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"

	"github.com/amnezia-vpn/amneziawg-windows/v3/conf"
	"github.com/amnezia-vpn/amneziawg-windows/v3/services"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

// All manager start RPCs share this lock, so the Finder can reserve an idle
// manager without invoking the usual "stop intersecting tunnels" behavior.
var finderActivation struct {
	sync.Mutex
	name string
}

func finderAdapterDown(name string) bool {
	interfaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, iface := range interfaces {
		if strings.EqualFold(iface.Name, name) && iface.Flags&net.FlagUp != 0 {
			return false
		}
	}
	return true
}

func finderServiceGone(name string) bool {
	m, err := serviceManager()
	if err != nil {
		return false
	}
	serviceName, err := services.ServiceNameOfTunnel(name)
	if err != nil {
		return false
	}
	service, err := m.OpenService(serviceName)
	if err == nil {
		_ = service.Close()
	}
	// Marked-for-delete is deliberately not "gone".
	return errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST)
}

// Must be called with finderActivation locked. An externally disconnected test
// may leave a claim behind; only clear it when nothing is left to shut down.
func finderHolding() bool {
	if finderActivation.name == "" {
		return false
	}
	if finderServiceGone(finderActivation.name) && finderAdapterDown(finderActivation.name) {
		finderActivation.name = ""
		return false
	}
	return true
}

func (s *ManagerService) StartFinder(name, endpoint string) (owned bool, err error) {
	if s.elevatedToken == 0 {
		return false, windows.ERROR_ACCESS_DENIED
	}
	finderActivation.Lock()
	defer finderActivation.Unlock()
	if finderHolding() || s.GlobalState() != TunnelStopped {
		return false, errors.New("disconnect active AmneziaWG tunnels before testing")
	}
	cfg, err := conf.LoadFromName(name)
	if err != nil {
		return false, err
	}
	if !strings.HasPrefix(name, "PIA-") || len(cfg.Peers) != 1 || cfg.Interface.TableOff ||
		cfg.Interface.PreUp != "" || cfg.Interface.PostUp != "" || cfg.Interface.PreDown != "" || cfg.Interface.PostDown != "" {
		return false, errors.New("test requires an imported PIA tunnel without hooks")
	}
	peer := cfg.Peers[0]
	if len(peer.AllowedIPs) != 1 || peer.AllowedIPs[0].Cidr != 0 || !peer.AllowedIPs[0].IP.Equal(net.IPv4zero) {
		return false, errors.New("test requires the imported PIA IPv4 default route")
	}
	expected, err := netip.ParseAddrPort(endpoint)
	if err != nil || expected.Port() != peer.Endpoint.Port || peer.Endpoint.Host != expected.Addr().String() {
		return false, errors.New("stored endpoint no longer matches the test; generate the tunnel again")
	}
	m, err := serviceManager()
	if err != nil {
		return false, err
	}
	names, err := m.ListServices()
	if err != nil {
		return false, err
	}
	// Also inspect SCM because Start may return before the tracking callback runs.
	for _, serviceName := range names {
		if !strings.HasPrefix(strings.ToLower(serviceName), "amneziawgtunnel$") {
			continue
		}
		service, err := m.OpenService(serviceName)
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			continue
		}
		if err != nil {
			return false, err
		}
		state, err := service.Query()
		_ = service.Close()
		if err != nil {
			return false, err
		}
		if state.State != svc.Stopped {
			return false, errors.New("disconnect active AmneziaWG tunnels before testing")
		}
	}
	if !finderServiceGone(name) || !finderAdapterDown(name) {
		return false, errors.New("the test tunnel has not finished shutting down")
	}
	path, err := cfg.Path()
	if err != nil {
		return false, err
	}
	finderActivation.name = name
	return true, InstallTunnel(path)
}

func (s *ManagerService) FinishFinder(name string) error {
	if s.elevatedToken == 0 {
		return windows.ERROR_ACCESS_DENIED
	}
	finderActivation.Lock()
	defer finderActivation.Unlock()
	if finderActivation.name == "" {
		return nil
	}
	if finderActivation.name != name || finderHolding() {
		return errors.New("test tunnel is still active or shutting down")
	}
	return nil
}

func (t *Tunnel) StartFinder(endpoint string) (owned bool, err error) {
	rpcMutex.Lock()
	defer rpcMutex.Unlock()
	if err = rpcEncoder.Encode(StartFinderMethodType); err != nil {
		return
	}
	if err = rpcEncoder.Encode(t.Name); err != nil {
		return
	}
	if err = rpcEncoder.Encode(endpoint); err != nil {
		return
	}
	if err = rpcDecoder.Decode(&owned); err != nil {
		return
	}
	err = rpcDecodeError()
	return
}

func (t *Tunnel) FinishFinder() error {
	rpcMutex.Lock()
	defer rpcMutex.Unlock()
	if err := rpcEncoder.Encode(FinishFinderMethodType); err != nil {
		return err
	}
	if err := rpcEncoder.Encode(t.Name); err != nil {
		return err
	}
	return rpcDecodeError()
}

func (s *ManagerService) CreateFinder(config *conf.Config) (*Tunnel, error) {
	if s.elevatedToken == 0 {
		return nil, windows.ERROR_ACCESS_DENIED
	}
	if !strings.HasPrefix(config.Name, "PIA-") {
		return nil, errors.New("invalid PIA Finder tunnel name")
	}
	// Unlike the native editor operation, importing a generated PIA tunnel
	// may not replace a tunnel created after the UI checked existing names.
	if err := config.Save(false); err != nil {
		return nil, err
	}
	return &Tunnel{Name: config.Name}, nil
}
