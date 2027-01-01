//go:build with_ebpf && (linux || android)

package listener

import (
	"net"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/internal/ebpfsocket"
	"github.com/sagernet/sing/service"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
)

type udpRegistrationState struct {
	disabled bool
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

func wrapPacketConn(conn net.PacketConn, cleanup func()) net.PacketConn {
	return commonEBPF.WrapPacketConnCleanup(conn, cleanup)
}
