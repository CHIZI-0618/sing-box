package listener

import (
	"net"
	"os"

	M "github.com/sagernet/sing/common/metadata"
)

// Publish the raw I/O socket and its Close owner together. Close may have
// won while the transport was starting, in which case roll back both.
func (l *Listener) adoptUDP(raw *net.UDPConn, addr M.Socksaddr, wrap func(*net.UDPConn) net.PacketConn) (net.PacketConn, error) {
	cleanup, err := l.registerUDP(raw)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	var owner net.PacketConn = raw
	if wrap != nil {
		owner = wrap(raw)
	}
	owner = wrapPacketConn(owner, cleanup)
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
