//go:build !with_ebpf || (!linux && !android)

package listener

import "net"

type udpRegistrationState struct{}

func (*Listener) initUDPRegistration(bool)                            {}
func (*Listener) registerUDP(net.PacketConn) (func(), error)          { return nil, nil }
func (*Listener) registerPrimaryUDP(*net.UDPConn) error               { return nil }
func (*Listener) bindUDPTransport(conn net.PacketConn) net.PacketConn { return conn }
func (*Listener) releaseUDP()                                         {}
func (*Listener) addEBPFCleanup(func())                               {}
func (*Listener) runEBPFCleanups()                                    {}
