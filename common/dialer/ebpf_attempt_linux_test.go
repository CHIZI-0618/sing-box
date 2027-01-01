//go:build with_ebpf && (linux || android)

package dialer

import (
	"context"
	"errors"
	"net"
	"slices"
	"syscall"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common"
	M "github.com/sagernet/sing/common/metadata"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
)

type attemptRegistry struct {
	commonEBPF.SocketRegistry
	next      uint64
	released  []uint64
	winner    uint64
	readCount int
	register  func()
}

func (*attemptRegistry) NeedsUserspaceRegistration() bool { return true }
func (*attemptRegistry) NeedsUserspaceUnregister() bool   { return true }
func (r *attemptRegistry) RegisterSocket(syscall.RawConn) (commonEBPF.SocketRegistration, error) {
	if r.register != nil {
		r.register()
	}
	r.next++
	return commonEBPF.SocketRegistration{Cookie: r.next}, nil
}
func (r *attemptRegistry) UnregisterCookie(cookie uint64) error {
	r.released = append(r.released, cookie)
	return nil
}

func BenchmarkSocketAttemptRollback(b *testing.B) {
	r := new(attemptRegistry)
	b.ReportAllocs()
	for b.Loop() {
		a := newSocketAttempt(r)
		if err := a.control("", "", nil); err != nil {
			b.Fatal(err)
		}
		a.finish(nil)
		r.released = r.released[:0]
	}
}

func (r *attemptRegistry) SocketCookie(syscall.RawConn) (uint64, error) {
	r.readCount++
	return r.winner, nil
}

type attemptManager struct {
	adapter.NetworkManager
	registry commonEBPF.SocketRegistry
}

func (m *attemptManager) EBPFSelfBypassRegistry() commonEBPF.SocketRegistry { return m.registry }

func TestSocketAttemptOwnership(t *testing.T) {
	winner, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer winner.Close()
	for _, tc := range []struct {
		name     string
		cookie   uint64
		released []uint64
	}{
		{"winner", 2, []uint64{1, 3}},
		{"unidentified", 0, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &attemptRegistry{winner: tc.cookie}
			a := newSocketAttempt(r)
			for range 3 {
				if err := a.control("", "", nil); err != nil {
					t.Fatal(err)
				}
			}
			a.finish(winner)
			a.finish(nil)
			if !slices.Equal(r.released, tc.released) {
				t.Fatalf("released %v", r.released)
			}
			if err := a.control("", "", nil); !errors.Is(err, net.ErrClosed) || !slices.Equal(r.released, append(tc.released, 4)) {
				t.Fatalf("late control %v, released %v", err, r.released)
			}
		})
	}
}

func TestSocketAttemptLateControl(t *testing.T) {
	started, resume := make(chan struct{}), make(chan struct{})
	r := &attemptRegistry{register: func() { close(started); <-resume }}
	a := newSocketAttempt(r)
	result := make(chan error, 1)
	go func() { result <- a.control("", "", nil) }()
	<-started
	a.finish(nil)
	close(resume)
	if err := <-result; !errors.Is(err, net.ErrClosed) || !slices.Equal(r.released, []uint64{1}) {
		t.Fatalf("late control %v, released %v", err, r.released)
	}
}

func TestDialSocketOwnerAndControlOrder(t *testing.T) {
	r := &attemptRegistry{winner: 1}
	m := &attemptManager{registry: r}
	d := &DefaultDialer{networkManager: m}
	var dialer net.Dialer
	dialer.ControlContext = func(context.Context, string, string, syscall.RawConn) error { return syscall.EPERM }
	if _, err := d.dialWithSelfBypass(t.Context(), dialer, "udp4", "127.0.0.1:9"); !errors.Is(err, syscall.EPERM) || r.next != 0 {
		t.Fatalf("failed control: %v, registrations %d", err, r.next)
	}
	dialer.ControlContext = func(context.Context, string, string, syscall.RawConn) error { m.registry = nil; return nil }
	conn, err := d.dialWithSelfBypass(t.Context(), dialer, "udp4", "127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	conn, err = d.trackConn(t.Context(), M.Socksaddr{}, conn, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := conn.(*udpConn); !ok {
		t.Errorf("lost UDP EOF handling: %T", conn)
	}
	if _, ok := common.Cast[*net.UDPConn](conn); !ok {
		t.Error("lost raw socket")
	}
	_ = conn.Close()
	_ = conn.Close()
	if r.next != 1 || r.readCount != 1 || !slices.Equal(r.released, []uint64{1}) {
		t.Fatalf("registrations %d, lookups %d, released %v", r.next, r.readCount, r.released)
	}
}

func TestUDPEgressReclaimsFailedAndRemovedMembers(t *testing.T) {
	r := new(attemptRegistry)
	m := &egressRegistrations{tracker: r, sockets: make(map[uint64]syscall.RawConn)}
	config := net.ListenConfig{Control: m.register}
	first, err := config.ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if duplicate, err := config.ListenPacket(t.Context(), "udp4", first.LocalAddr().String()); !errors.Is(err, syscall.EADDRINUSE) {
		if duplicate != nil {
			_ = duplicate.Close()
		}
		t.Fatalf("expected bind failure, got %v", err)
	}
	next, err := config.ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if !slices.Equal(r.released, []uint64{2}) {
		t.Fatalf("failed bind released %v", r.released)
	}
	_ = first.Close()
	last, err := config.ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer last.Close()
	if !slices.Equal(r.released, []uint64{2, 1}) {
		t.Fatalf("interface removal released %v", r.released)
	}
	m.release()
	m.release()
	slices.Sort(r.released)
	if !slices.Equal(r.released, []uint64{1, 2, 3, 4}) {
		t.Fatalf("transport close released %v", r.released)
	}
	if err := m.register("", "", nil); !errors.Is(err, net.ErrClosed) || r.next != 4 {
		t.Fatalf("late registration: %v, registrations %d", err, r.next)
	}
}
