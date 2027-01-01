//go:build !with_ebpf || (!linux && !android)

package listener

import "net"

type udpRegistrationState struct{}

func (*Listener) initUDPRegistration(bool)                        {}
func (*Listener) registerUDP(net.PacketConn) (func(), error)      { return nil, nil }
func wrapPacketConn(conn net.PacketConn, _ func()) net.PacketConn { return conn }
