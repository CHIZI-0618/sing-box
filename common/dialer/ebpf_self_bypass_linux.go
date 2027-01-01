//go:build with_ebpf && (linux || android)

package dialer

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/internal/ebpfsocket"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	"github.com/database64128/tfo-go/v2"
)

func bindEBPFSelfBypassPacketConnLifecycle(networkManager adapter.NetworkManager, conn net.PacketConn) (net.PacketConn, error) {
	cleanup, err := commonEBPF.RegisterPacketConnCleanup(ebpfsocket.RegistryFrom(networkManager), conn)
	if err != nil {
		return nil, err
	}
	return commonEBPF.WrapPacketConnCleanup(conn, cleanup), nil
}

// A control can run for more than one candidate. Keep the common single
// registration inline and transfer all cookies out of the lock at completion.
type socketAttempt struct {
	tracker commonEBPF.SocketRegistry
	access  sync.Mutex
	first   [1]uint64
	pending []uint64
	done    bool
	mixed   bool
}

func newSocketAttempt(tracker commonEBPF.SocketRegistry) *socketAttempt {
	a := &socketAttempt{tracker: tracker}
	a.pending = a.first[:0]
	return a
}

func (a *socketAttempt) control(_, _ string, raw syscall.RawConn) error {
	reg, err := a.tracker.RegisterSocket(raw)
	if err != nil || !a.tracker.NeedsUserspaceUnregister() {
		return err
	}
	a.access.Lock()
	if a.done {
		a.access.Unlock()
		if reg.Active() {
			_ = a.tracker.UnregisterCookie(reg.Cookie)
		}
		return net.ErrClosed
	}
	if !reg.Active() {
		// A storage-only winner may have no cookie even if a loser did.
		a.mixed = true
	} else if !slices.Contains(a.pending, reg.Cookie) {
		a.pending = append(a.pending, reg.Cookie)
	}
	a.access.Unlock()
	return nil
}

// finish rolls back failures and losing candidates. A sole successful
// registration belongs to the returned socket. If competing sockets cannot
// be distinguished, leave reclamation to the registry instead of deleting
// a potentially live bypass entry.
func (a *socketAttempt) finish(winner net.Conn) {
	a.access.Lock()
	a.done = true
	pending, mixed := a.pending, a.mixed
	a.pending = nil
	a.access.Unlock()
	var keep uint64
	if winner != nil {
		if len(pending) == 0 || len(pending) == 1 && !mixed {
			return
		}
		socket, ok := winner.(syscall.Conn)
		if !ok {
			return
		}
		raw, err := socket.SyscallConn()
		if err != nil {
			return
		}
		keep, err = a.tracker.SocketCookie(raw)
		if err != nil || keep == 0 {
			return
		}
	}
	for _, cookie := range pending {
		if cookie != keep {
			_ = a.tracker.UnregisterCookie(cookie)
		}
	}
}

func (d *DefaultDialer) udpEgressControl() control.Func {
	if ebpfsocket.RegistryFrom(d.networkManager) == nil {
		return d.udpListener.Control
	}
	// sing-tun has already bound the member to its interface. Repeating
	// SO_BINDTOIFINDEX here can fail with EPERM even for the same index.
	return control.Append(d.udpListener.Control, d.networkManager.ProtectFunc())
}

// WatchUDPEgress supplies a remove callback per member. Bind registrations
// to that member, including sockets opened before a failed add.
func (d *DefaultDialer) trackUDPEgressAdd(add udpEgressAddFunc) udpEgressAddFunc {
	if ebpfsocket.RegistryFrom(d.networkManager) == nil {
		return add
	}
	return func(index int, prefix netip.Prefix, base control.Func) (func(), error) {
		tracker := d.selfBypassTracker()
		if tracker == nil {
			return add(index, prefix, base)
		}
		attempt := newSocketAttempt(tracker)
		remove, err := add(index, prefix, control.Append(base, attempt.control))
		if err != nil {
			attempt.finish(nil)
			return nil, err
		}
		return sync.OnceFunc(func() {
			attempt.finish(nil)
			remove()
		}), nil
	}
}

// OpenUDP hands socket ownership to the transport. Roll back registration
// on a failed bind before OpenUDP retries on a different interface.
func (d *DefaultDialer) openUDPWithSelfBypass(addr netip.Addr, base control.Func, open func(netip.Addr, control.Func) error) error {
	tracker := d.selfBypassTracker()
	if tracker == nil {
		return open(addr, base)
	}
	attempt := newSocketAttempt(tracker)
	err := open(addr, control.Append(base, attempt.control))
	if err != nil {
		attempt.finish(nil)
	}
	return err
}

func (d *DefaultDialer) selfBypassTracker() commonEBPF.SocketRegistry {
	tracker := ebpfsocket.RegistryFrom(d.networkManager)
	if tracker == nil || !tracker.NeedsUserspaceRegistration() {
		return nil
	}
	return tracker
}

// net.Dialer ignores Control when ControlContext is present.
func appendSocketControl(d *net.Dialer, configure control.Func) {
	if configure == nil {
		return
	}
	if base := d.ControlContext; base != nil {
		d.ControlContext = func(ctx context.Context, network, address string, raw syscall.RawConn) error {
			if err := base(ctx, network, address, raw); err != nil {
				return err
			}
			return configure(network, address, raw)
		}
	} else {
		d.Control = control.Append(d.Control, configure)
	}
}

// Install registration last, on a private dialer copy for each attempt.
// Interface selection, binding and port reservation must succeed first.
func (d *DefaultDialer) dialWithSelfBypass(ctx context.Context, dialer net.Dialer, network, address string) (net.Conn, error) {
	return d.dialWithSelfBypassRetry(network, func(controlFunc control.Func) (net.Conn, error) {
		current := dialer
		appendSocketControl(&current, controlFunc)
		return current.DialContext(ctx, network, address)
	})
}

func (d *DefaultDialer) dialWithSelfBypassRetry(network string, dial func(control.Func) (net.Conn, error)) (net.Conn, error) {
	for retry := 0; ; retry++ {
		tracker := d.selfBypassTracker()
		var attempt *socketAttempt
		var configure control.Func
		if tracker != nil {
			attempt = newSocketAttempt(tracker)
			configure = attempt.control
		}
		conn, err := dial(configure)
		if err != nil {
			if attempt != nil {
				attempt.finish(nil)
			}
			if retry < ebpfOutboundPortRetries && ebpfOutboundPortCollided(d.networkManager, network, err) {
				continue
			}
			return conn, err
		}
		if attempt != nil {
			attempt.finish(conn)
			conn = commonEBPF.BindSocketConn(tracker, conn)
		}
		return conn, nil
	}
}

func (d *DefaultDialer) dialSlowWithSelfBypass(dialer *tfo.Dialer, ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn := d.newSlowOpenConn(ctx, network, destination)
	if d.selfBypassTracker() != nil || ebpfsocket.LocalSocketAssign(d.networkManager) {
		conn.dialFunc = func(dialCtx context.Context, network, address string, payload []byte) (net.Conn, error) {
			return d.dialWithSelfBypassRetry(network, func(controlFunc control.Func) (net.Conn, error) {
				current := *dialer
				appendSocketControl(&current.Dialer, controlFunc)
				return current.DialContext(dialCtx, network, address, payload)
			})
		}
	}
	return conn, nil
}

// AppendEBPFSelfBypass appends the eBPF self-bypass registration callback to a
// socket control chain. It is also used by integrations that create sockets
// outside DefaultDialer, such as endpoint-specific network stacks.
func AppendEBPFSelfBypass(networkManager adapter.NetworkManager, controlFunc control.Func) control.Func {
	tracker := ebpfsocket.RegistryFrom(networkManager)
	if tracker == nil {
		return controlFunc
	}
	selfBypassFunc := func(_ string, _ string, rawConn syscall.RawConn) error {
		if !tracker.NeedsUserspaceRegistration() {
			return nil
		}
		_, err := tracker.RegisterSocket(rawConn)
		return err
	}
	return control.Append(controlFunc, selfBypassFunc)
}
