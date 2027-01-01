//go:build with_ebpf && (linux || android)

package ikev2

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/service"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	"github.com/stretchr/testify/require"
)

type testEBPFSelfBypassNetworkManager struct {
	adapter.NetworkManager
	registry commonEBPF.SocketRegistry
}

func (m *testEBPFSelfBypassNetworkManager) EBPFSelfBypassRegistry() commonEBPF.SocketRegistry {
	return m.registry
}

type testEBPFSelfBypassRegistry struct {
	mu                   sync.Mutex
	needsRegistration    bool
	needsUnregister      bool
	registerErr          error
	nextCookie           uint64
	cookiesByFD          map[uintptr]uint64
	fdByCookie           map[uint64]uintptr
	registerCalls        int
	unregisterCalls      int
	unregisterFDAlive    []bool
	registeredCookieList []uint64
	released             []uint64
}

func newTestEBPFSelfBypassRegistry(needsUnregister bool) *testEBPFSelfBypassRegistry {
	return &testEBPFSelfBypassRegistry{
		needsRegistration: true,
		needsUnregister:   needsUnregister,
		nextCookie:        100,
		cookiesByFD:       make(map[uintptr]uint64),
		fdByCookie:        make(map[uint64]uintptr),
	}
}

func (r *testEBPFSelfBypassRegistry) NeedsUserspaceRegistration() bool {
	return r.needsRegistration
}

func (r *testEBPFSelfBypassRegistry) NeedsUserspaceUnregister() bool {
	return r.needsUnregister
}

func (r *testEBPFSelfBypassRegistry) SocketCookie(raw syscall.RawConn) (uint64, error) {
	var fd uintptr
	err := raw.Control(func(rawFD uintptr) {
		fd = rawFD
	})
	if err != nil {
		return 0, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	cookie, ok := r.cookiesByFD[fd]
	if !ok {
		r.nextCookie++
		cookie = r.nextCookie
		r.cookiesByFD[fd] = cookie
		r.fdByCookie[cookie] = fd
	}
	return cookie, nil
}

func (r *testEBPFSelfBypassRegistry) RegisterSocket(raw syscall.RawConn) (commonEBPF.SocketRegistration, error) {
	cookie, err := r.SocketCookie(raw)
	if err != nil {
		return commonEBPF.SocketRegistration{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.registerCalls++
	if r.registerErr != nil {
		return commonEBPF.SocketRegistration{}, r.registerErr
	}
	r.registeredCookieList = append(r.registeredCookieList, cookie)
	return commonEBPF.SocketRegistration{Cookie: cookie}, nil
}

func (r *testEBPFSelfBypassRegistry) UnregisterCookie(cookie uint64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.unregisterCalls++
	r.released = append(r.released, cookie)
	fd := r.fdByCookie[cookie]
	_, err := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_TYPE)
	r.unregisterFDAlive = append(r.unregisterFDAlive, err == nil)
	return nil
}

func TestIKEv2ServerListenUDPEBPFSelfBypassLifecycle(t *testing.T) {
	t.Run("scope_releases_captured_cookie_after_transport_close", func(t *testing.T) {
		registry := newTestEBPFSelfBypassRegistry(true)
		logger := log.NewNOPFactory().Logger()
		scope := adapter.NewScope(t.Context(), logger)
		manager := &testEBPFSelfBypassNetworkManager{registry: registry}
		server := &ServerEndpoint{
			endpointBase: endpointBase{
				logger:  logger,
				network: manager,
			},
			ctx: service.ContextWith[adapter.NetworkManager](t.Context(), manager),
			options: option.IKEv2ServerEndpointOptions{
				ListenOptions: option.ListenOptions{
					Listen: new(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
				},
			},
		}
		packetConn, err := server.listenUDP(scope, 0)
		require.NoError(t, err)
		require.Equal(t, 1, registry.registerCalls)
		require.Equal(t, 0, registry.unregisterCalls)

		require.IsType(t, (*net.UDPConn)(nil), packetConn)
		conn := bufio.NewPacketConn(packetConn)
		_, readBatchOK := bufio.CreatePacketBatchReadWaiter(conn)
		require.True(t, readBatchOK)
		_, writeBatchOK := bufio.CreatePacketBatchWriter(conn)
		require.True(t, writeBatchOK)

		// sing-ikev2 can close the raw socket before the listener's scope
		// unwinds. Cleanup must use the original cookie, even if the port
		// has already been reused and the active registry has changed.
		addr := packetConn.LocalAddr().(*net.UDPAddr)
		require.NoError(t, packetConn.Close())
		require.Zero(t, registry.unregisterCalls)
		rebound, err := net.ListenUDP("udp4", addr)
		require.NoError(t, err)
		defer rebound.Close()
		replacement := newTestEBPFSelfBypassRegistry(true)
		manager.registry = replacement
		require.NoError(t, scope.Close())
		require.NoError(t, scope.Close())
		require.Equal(t, registry.registeredCookieList, registry.released)
		require.Zero(t, replacement.unregisterCalls)
		_, err = rebound.WriteToUDP([]byte("test"), addr)
		require.NoError(t, err)
	})

	t.Run("scope_close_cleans_up_before_server_start", func(t *testing.T) {
		registry := newTestEBPFSelfBypassRegistry(true)
		logger := log.NewNOPFactory().Logger()
		scope := adapter.NewScope(t.Context(), logger)
		manager := &testEBPFSelfBypassNetworkManager{registry: registry}
		server := &ServerEndpoint{
			endpointBase: endpointBase{
				logger:  logger,
				network: manager,
			},
			ctx: service.ContextWith[adapter.NetworkManager](t.Context(), manager),
			options: option.IKEv2ServerEndpointOptions{
				ListenOptions: option.ListenOptions{
					Listen: new(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
				},
			},
		}
		_, err := server.listenUDP(scope, 0)
		require.NoError(t, err)
		require.Equal(t, 1, registry.registerCalls)
		require.Equal(t, 0, registry.unregisterCalls)

		require.NoError(t, scope.Close())
		require.Equal(t, 1, registry.unregisterCalls)
		require.Equal(t, []bool{true}, registry.unregisterFDAlive)
	})

	t.Run("kernel_owned_does_not_wrap", func(t *testing.T) {
		registry := newTestEBPFSelfBypassRegistry(false)
		logger := log.NewNOPFactory().Logger()
		scope := adapter.NewScope(t.Context(), logger)
		manager := &testEBPFSelfBypassNetworkManager{registry: registry}
		server := &ServerEndpoint{
			endpointBase: endpointBase{
				logger:  logger,
				network: manager,
			},
			ctx: service.ContextWith[adapter.NetworkManager](t.Context(), manager),
			options: option.IKEv2ServerEndpointOptions{
				ListenOptions: option.ListenOptions{
					Listen: new(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
				},
			},
		}
		packetConn, err := server.listenUDP(scope, 0)
		require.NoError(t, err)
		require.IsType(t, (*net.UDPConn)(nil), packetConn)
		require.Equal(t, 1, registry.registerCalls)
		require.NoError(t, scope.Close())
		require.Equal(t, 0, registry.unregisterCalls)
	})

	t.Run("register_error_closes_listener", func(t *testing.T) {
		registerErr := errors.New("mock self-bypass register failed")
		registry := newTestEBPFSelfBypassRegistry(true)
		registry.registerErr = registerErr
		logger := log.NewNOPFactory().Logger()
		scope := adapter.NewScope(t.Context(), logger)
		manager := &testEBPFSelfBypassNetworkManager{registry: registry}
		server := &ServerEndpoint{
			endpointBase: endpointBase{
				logger:  logger,
				network: manager,
			},
			ctx: service.ContextWith[adapter.NetworkManager](t.Context(), manager),
			options: option.IKEv2ServerEndpointOptions{
				ListenOptions: option.ListenOptions{
					Listen: new(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
				},
			},
		}
		packetConn, err := server.listenUDP(scope, 0)
		require.ErrorIs(t, err, registerErr)
		require.Nil(t, packetConn)
		require.Equal(t, 1, registry.registerCalls)
		require.Equal(t, 0, registry.unregisterCalls)
		for fd := range registry.cookiesByFD {
			_, sockErr := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_TYPE)
			require.Error(t, sockErr, "listener FD must be closed when registration fails")
		}
		require.NoError(t, scope.Close())
	})
}
