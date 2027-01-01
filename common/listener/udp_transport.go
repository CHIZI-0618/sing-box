package listener

import (
	"net"
	"os"

	M "github.com/sagernet/sing/common/metadata"
)

// Publish the raw I/O socket and its Close owner together. Close may have
// won while the transport was starting, in which case roll back both.
func (l *Listener) adoptUDP(raw *net.UDPConn, addr M.Socksaddr, wrap func(*net.UDPConn) net.PacketConn) (net.PacketConn, error) {
	owner, err := l.bindPacketConn(raw, wrap)
	if err != nil {
		return nil, err
	}
	l.interfaceAccess.Lock()
	if l.shutdown.Load() || l.udpOwner != nil {
		l.interfaceAccess.Unlock()
		_ = owner.Close()
		if l.shutdown.Load() {
			return nil, net.ErrClosed
		}
		return nil, os.ErrExist
	}
	l.udpConn = raw
	l.udpOwner = owner
	l.udpAddr = addr
	l.interfaceAccess.Unlock()
	return owner, nil
}

// Register the bound socket before handing it to a transport. A failed
// registration must not construct a transport or start interface watchers.
func (l *Listener) bindPacketConn(conn net.PacketConn, wrap func(*net.UDPConn) net.PacketConn) (net.PacketConn, error) {
	cleanup, err := l.registerUDP(conn)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if wrap != nil {
		conn = wrap(conn.(*net.UDPConn))
	}
	return wrapPacketConn(conn, cleanup), nil
}
