//go:build with_ebpf && (linux || android)

package dialer

import (
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-wireguard/udp"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	"github.com/stretchr/testify/require"
)

// Only the capability query is valid when the kernel owns registration.
type kernelPeerRegistry struct{ commonEBPF.SocketRegistry }

func (kernelPeerRegistry) NeedsUserspaceRegistration() bool { return false }

// Exercise the shared Tailscale, NetBird and WireGuard UDP listener. A busy
// previous IPv6 port forces ListenPair to close the first IPv4 socket and
// retry. OpenUDP has no close callback for successful transport sockets.
func TestPeerUDPListener(t *testing.T) {
	v4, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer v4.Close()
	v6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer v6.Close()
	busy := v6.LocalAddr().(*net.UDPAddr).AddrPort().Port()

	check := func(t *testing.T, registry commonEBPF.SocketRegistry, previous uint16) uint16 {
		t.Helper()
		d := &DefaultDialer{networkManager: &attemptManager{registry: registry}}
		pair, err := udp.ListenPair(t.Context(), d, nil, log.NewNOPFactory().Logger(), 0, previous, N.ReadWaitOptions{MTU: 1500, BatchSize: 8}, nil)
		require.NoError(t, err)
		defer func() {
			for _, socket := range pair {
				if socket != nil {
					socket.Close()
				}
			}
		}()
		require.NotNil(t, pair[0])
		port := pair[0].LocalPort()
		require.NotEqual(t, busy, port)
		for i, sink := range []*net.UDPConn{v4, v6} {
			socket := pair[i]
			require.NotNil(t, socket)
			require.Equal(t, port, socket.LocalPort())
			dst := M.SocksaddrFromNet(sink.LocalAddr())
			require.NoError(t, socket.WritePackets([]*buf.Buffer{buf.As([]byte("peer"))}, dst))
			require.NoError(t, sink.SetReadDeadline(time.Now().Add(2*time.Second)))
			var payload [8]byte
			n, source, err := sink.ReadFromUDPAddrPort(payload[:])
			require.NoError(t, err)
			require.Equal(t, port, source.Port())
			require.Equal(t, "peer", string(payload[:n]))
		}
		return port
	}

	t.Run("kernel", func(t *testing.T) {
		port := check(t, kernelPeerRegistry{}, busy)
		require.Equal(t, port, check(t, kernelPeerRegistry{}, port))
	})
	t.Run("userspace", func(t *testing.T) {
		tracker, err := commonEBPF.NewSelfBypassWithCapacity(2)
		require.NoError(t, err)
		defer tracker.Close()
		requireBPFPrivilegeOrSkip(t, tracker)
		const rounds = 8
		for range rounds {
			port := check(t, tracker, busy)
			require.Equal(t, port, check(t, tracker, port))
		}
		stats := tracker.Diagnostics()
		t.Logf("reclaim attempts=%d sockets=%d failures=%d", stats.ReclaimAttempts, stats.ReclaimedSockets, stats.ReclaimFailures)
		require.Zero(t, stats.ReclaimFailures)
		// Two dual-stack pairs per round, minus the two slots that can remain occupied.
		require.GreaterOrEqual(t, stats.ReclaimedSockets, uint64(4*rounds-2))
	})
}
