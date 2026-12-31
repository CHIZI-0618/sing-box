//go:build with_ebpf && (linux || android)

package ebpf

import (
	"context"
	"errors"
	"net/netip"
	"syscall"
	"testing"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"

	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/json/badoption"
)

func TestInternalListenerNetworkNamespaceCookie(t *testing.T) {
	newListener := func(network string, _ bool, port uint16) *listener.Listener {
		return listener.New(listener.Options{
			Context: context.Background(),
			Logger:  log.NewNOPFactory().Logger(),
			Network: []string{network},
			Listen: option.ListenOptions{
				Listen:     common.Ptr(badoption.Addr(netip.IPv4Unspecified())),
				ListenPort: port,
			},
			DisablePacketOutput: true,
			DisableLog:          true,
		})
	}
	var listeners internalListenerSet
	if err := listeners.start(true, true, true, false, newListener); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listeners.close() })

	t.Run("same namespace", func(t *testing.T) {
		original := listenerSocketNetnsCookie
		t.Cleanup(func() { listenerSocketNetnsCookie = original })
		calls := 0
		listenerSocketNetnsCookie = func(int) (uint64, error) {
			calls++
			return 42, nil
		}

		cookie, err := listeners.networkNamespaceCookie()
		if err != nil {
			t.Fatal(err)
		}
		if cookie != 42 || calls != 2 {
			t.Fatalf("got cookie=%d after %d listener reads; want cookie=42 after 2 reads", cookie, calls)
		}
	})

	t.Run("mixed namespaces", func(t *testing.T) {
		original := listenerSocketNetnsCookie
		t.Cleanup(func() { listenerSocketNetnsCookie = original })
		calls := 0
		listenerSocketNetnsCookie = func(int) (uint64, error) {
			calls++
			return uint64(40 + calls), nil
		}

		if _, err := listeners.networkNamespaceCookie(); err == nil {
			t.Fatal("expected listeners in different namespaces to be rejected")
		}
	})

	t.Run("cookie failure", func(t *testing.T) {
		original := listenerSocketNetnsCookie
		t.Cleanup(func() { listenerSocketNetnsCookie = original })
		wantErr := errors.New("cookie unavailable")
		listenerSocketNetnsCookie = func(int) (uint64, error) { return 0, wantErr }

		if _, err := listeners.networkNamespaceCookie(); !errors.Is(err, wantErr) {
			t.Fatalf("got error %v, want wrapped %v", err, wantErr)
		}
	})
}

func TestInternalListenerNetworkNamespaceCookieRequiresListeners(t *testing.T) {
	var listeners internalListenerSet
	if _, err := listeners.networkNamespaceCookie(); err == nil {
		t.Fatal("expected empty listener set to fail")
	}
}

func TestInternalListenerRegistrationFailureDoesNotRetainClosedSlot(t *testing.T) {
	var listeners internalListenerSet
	wantErr := errors.New("registration failed")
	err := listeners.start(false, true, true, false, func(network string, _ bool, port uint16) *listener.Listener {
		return listener.New(listener.Options{
			Context: context.Background(),
			Logger:  log.NewNOPFactory().Logger(),
			Network: []string{network},
			Listen: option.ListenOptions{
				Listen:     common.Ptr(badoption.Addr(netip.AddrFrom4([4]byte{127, 0, 0, 1}))),
				ListenPort: port,
			},
			DisablePacketOutput: true,
			DisableLog:          true,
		})
	}, func(*listener.Listener) (func() error, error) {
		return nil, wantErr
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("start error = %v, want %v", err, wantErr)
	}
	if !listeners.isClosed() || listeners.port != 0 {
		t.Fatal("failed listener registration left a closed listener published")
	}
}

type listenerRegistryTest struct {
	commonEBPF.SocketRegistry
	registered int
	failSecond bool
	removed    []uint64
	cleanupErr error
}

func (*listenerRegistryTest) NeedsUserspaceRegistration() bool { return true }
func (*listenerRegistryTest) NeedsUserspaceUnregister() bool   { return true }
func (r *listenerRegistryTest) RegisterSocket(_ syscall.RawConn) (commonEBPF.SocketRegistration, error) {
	r.registered++
	if r.failSecond && r.registered == 2 {
		return commonEBPF.SocketRegistration{}, syscall.ENOSPC
	}
	return commonEBPF.SocketRegistration{Cookie: uint64(10 + r.registered)}, nil
}
func (r *listenerRegistryTest) UnregisterCookie(cookie uint64) error {
	r.removed = append(r.removed, cookie)
	return r.cleanupErr
}

func TestInternalListenerRegistrationOwnership(t *testing.T) {
	for _, partial := range []bool{false, true} {
		var listeners internalListenerSet
		registry := &listenerRegistryTest{failSecond: partial, cleanupErr: errors.New("cleanup failed")}
		err := listeners.start(true, true, true, false, func(network string, _ bool, port uint16) *listener.Listener {
			return listener.New(listener.Options{Context: t.Context(), Logger: log.NewNOPFactory().Logger(), Network: []string{network}, Listen: option.ListenOptions{Listen: common.Ptr(badoption.Addr(netip.MustParseAddr("127.0.0.1"))), ListenPort: port}, DisablePacketOutput: true, DisableLog: true, DisableSelfBypass: true})
		}, func(l *listener.Listener) (func() error, error) { return registerInternalListener(registry, l) })
		if (partial && !errors.Is(err, syscall.ENOSPC)) || (!partial && err != nil) {
			t.Fatal(err)
		}
		if err = listeners.close(); !errors.Is(err, registry.cleanupErr) {
			t.Fatalf("lost unregister error: %v", err)
		}
		if err = listeners.close(); err != nil {
			t.Fatal(err)
		}
		if partial {
			if len(registry.removed) != 1 || registry.removed[0] != 11 {
				t.Fatalf("rollback %v", registry.removed)
			}
		} else if len(registry.removed) != 2 || registry.removed[0] != 12 || registry.removed[1] != 11 {
			t.Fatalf("close %v", registry.removed)
		}
	}
}
