//go:build with_ebpf && (linux || android)

package dialer

import (
	"errors"
	"net"
	"sync"
	"syscall"

	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
)

// NewUDPEgressConn owns its member sockets internally. Unlike WatchUDPEgress
// it only exposes a pre-bind control, with no member removal callback. Keep
// registrations with this transport, never with the shared dialer or anchor.
func (d *DefaultDialer) newUDPEgressConn(conn *net.UDPConn, options tun.UDPEgressOptions) net.PacketConn {
	tracker := d.selfBypassTracker()
	if tracker == nil {
		return tun.NewUDPEgressConn(conn, options)
	}
	if !tracker.NeedsUserspaceUnregister() {
		options.Control = control.Append(options.Control, func(_, _ string, raw syscall.RawConn) error {
			_, err := tracker.RegisterSocket(raw)
			return err
		})
		return tun.NewUDPEgressConn(conn, options)
	}
	members := &egressRegistrations{tracker: tracker, sockets: make(map[uint64]syscall.RawConn)}
	options.Control = control.Append(options.Control, members.register)
	return commonEBPF.WrapPacketConnCleanup(tun.NewUDPEgressConn(conn, options), members.release)
}

type egressRegistrations struct {
	tracker commonEBPF.SocketRegistry
	access  sync.Mutex
	sockets map[uint64]syscall.RawConn
}

func (m *egressRegistrations) register(_, _ string, raw syscall.RawConn) error {
	// Prune failed binds and removed interfaces before consuming another slot.
	// RawConn checks the original Go socket even if its FD number was reused.
	var stale []uint64
	m.access.Lock()
	if m.sockets == nil {
		m.access.Unlock()
		return net.ErrClosed
	}
	for cookie, conn := range m.sockets {
		if err := conn.Control(func(uintptr) {}); errors.Is(err, net.ErrClosed) {
			delete(m.sockets, cookie)
			stale = append(stale, cookie)
		}
	}
	m.access.Unlock()
	for _, cookie := range stale {
		_ = m.tracker.UnregisterCookie(cookie)
	}

	reg, err := m.tracker.RegisterSocket(raw)
	if err != nil || !reg.Active() {
		return err
	}
	m.access.Lock()
	if m.sockets == nil {
		m.access.Unlock()
		_ = m.tracker.UnregisterCookie(reg.Cookie)
		return net.ErrClosed
	}
	m.sockets[reg.Cookie] = raw
	m.access.Unlock()
	return nil
}

func (m *egressRegistrations) release() {
	m.access.Lock()
	sockets := m.sockets
	m.sockets = nil
	m.access.Unlock()
	for cookie := range sockets {
		_ = m.tracker.UnregisterCookie(cookie)
	}
}
