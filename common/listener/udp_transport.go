package listener

import (
	"context"
	"net"
)

// ListenUDPForTransport lets the transport close its wrapper before the
// listener shuts down. Both owners share the bound socket's registration.
func (l *Listener) ListenUDPForTransport(config net.ListenConfig, wrap func(*net.UDPConn) net.PacketConn) (net.PacketConn, error) {
	conn, err := l.ListenUDPWithConfig(config)
	if err != nil {
		return nil, err
	}
	if wrap != nil {
		conn = wrap(l.udpConn)
	}
	return l.bindUDPTransport(conn), nil
}

// ListenPacketWithCleanup binds a packet socket like ListenPacket, but returns
// any eBPF self-bypass cleanup callback directly to the caller instead of
// binding its lifetime to Listener.Close. Callers that close short-lived or
// session-scoped UDP sockets before Listener.Close should invoke cleanup before
// closing the socket so the cookie is unregistered while the FD is still open.
func (l *Listener) ListenPacketWithCleanup(listenConfig net.ListenConfig, ctx context.Context, network string, address string) (net.PacketConn, func(), error) {
	packetConn, err := l.listenPacket(listenConfig, ctx, network, address)
	if err != nil {
		return nil, nil, err
	}
	cleanup, err := l.registerUDP(packetConn)
	if err != nil {
		_ = packetConn.Close()
		return nil, nil, err
	}
	return packetConn, cleanup, nil
}
