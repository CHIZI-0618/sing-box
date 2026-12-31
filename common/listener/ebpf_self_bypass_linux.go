//go:build with_ebpf && (linux || android)

package listener

import (
	"net"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/internal/ebpfsocket"
	"github.com/sagernet/sing/service"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
)

type udpRegistrationState struct {
	disabled       bool
	primaryCleanup func()
	ebpfAccess     sync.Mutex
	ebpfCleanups   []func()
}

func (l *Listener) initUDPRegistration(disabled bool) {
	l.disabled = disabled || l.listenOptions.NetNs != ""
}

func (l *Listener) registerUDP(conn net.PacketConn) (func(), error) {
	if l.disabled || l.ctx == nil {
		return nil, nil
	}
	manager := service.FromContext[adapter.NetworkManager](l.ctx)
	return commonEBPF.RegisterPacketConnCleanup(ebpfsocket.RegistryFrom(manager), conn)
}

func (l *Listener) registerPrimaryUDP(conn *net.UDPConn) error {
	cleanup, err := l.registerUDP(conn)
	l.primaryCleanup = cleanup
	return err
}

func (l *Listener) bindUDPTransport(conn net.PacketConn) net.PacketConn {
	return commonEBPF.WrapPacketConnCleanup(conn, l.primaryCleanup)
}

func (l *Listener) releaseUDP() {
	if l.primaryCleanup != nil {
		l.primaryCleanup()
	}
}

func (l *Listener) addEBPFCleanup(cleanup func()) {
	if cleanup == nil {
		return
	}
	l.ebpfAccess.Lock()
	if l.shutdown.Load() {
		l.ebpfAccess.Unlock()
		cleanup()
		return
	}
	l.ebpfCleanups = append(l.ebpfCleanups, cleanup)
	l.ebpfAccess.Unlock()
}

func (l *Listener) runEBPFCleanups() {
	l.releaseUDP()
	l.ebpfAccess.Lock()
	cleanups := l.ebpfCleanups
	l.ebpfCleanups = nil
	l.ebpfAccess.Unlock()
	for _, cleanup := range cleanups {
		cleanup()
	}
}
