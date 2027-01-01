//go:build with_ebpf && (linux || android)

package ebpf

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/common/udpio"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
)

type internalListenerHandler interface {
	adapter.ConnectionHandler
	adapter.OOBPacketHandler
}

func (i *Inbound) newInternalListener(
	handler internalListenerHandler,
	network string,
	ipv6Listener bool,
	port uint16,
) *listener.Listener {
	return i.newInternalListenerInNamespace(handler, network, ipv6Listener, port, "")
}

func (i *Inbound) newInternalListenerInNamespace(handler internalListenerHandler, network string, ipv6Listener bool, port uint16, namespace string) *listener.Listener {
	listenAddress := netip.IPv4Unspecified()
	if ipv6Listener {
		listenAddress = netip.IPv6Unspecified()
	}
	if namespace != "" && network == N.NetworkUDP {
		listenAddress = netip.AddrFrom4([4]byte{127, 0, 0, 1})
		if ipv6Listener {
			listenAddress = netip.IPv6Loopback()
		}
	}
	return listener.New(listener.Options{
		Context: i.ctx,
		Logger:  i.logger,
		Network: []string{network},
		Listen: option.ListenOptions{
			NetNs:      namespace,
			Listen:     common.Ptr(badoption.Addr(listenAddress)),
			ListenPort: port,
			// Keep the same explicit opt-in semantics as other inbound
			// listeners; the value comes from ebpf.udp_fragment.
			UDPFragmentDefault: i.udpFragment,
		},
		ConnectionHandler:   handler,
		OOBPacketHandler:    handler,
		DisablePacketOutput: true,
		DisableSelfBypass:   true,
		DisableLog:          true,
		SocketControl:       i.socketControl(ipv6Listener),
		// Intercepted connections are delivered over loopback or the private
		// link; MPTCP adds no path here and can prevent socket_assign's direct
		// listener lookup from matching the internal listener.
		DisableMultipathTCP: true,
	})
}

func (i *Inbound) newListener(network string, ipv6Listener bool, port uint16) *listener.Listener {
	return i.newInternalListener(i, network, ipv6Listener, port)
}

func (i *Inbound) startTCListeners() error {
	i.tcNamespaceAccess.Lock()
	defer i.tcNamespaceAccess.Unlock()
	if i.tcNamespace == nil {
		var err error
		i.tcNamespace, err = newTCNamespace()
		if err != nil {
			return err
		}
	}
	return i.tcListeners.start(
		i.enableTCP,
		i.enableUDP,
		true,
		i.socketAssignIPv6Enabled(),
		func(network string, ipv6 bool, port uint16) *listener.Listener {
			return i.newInternalListenerInNamespace(tcListenerHandler{i}, network, ipv6, port, i.tcNamespace.Path())
		},
		i.registerListenerSocket,
	)
}

type internalListenerSet struct {
	unregister []func() error
	access     sync.RWMutex
	tcp4       *listener.Listener
	tcp6       *listener.Listener
	udp4       *listener.Listener
	udp6       *listener.Listener
	udp4Batch  udpio.OOBPacketBatchWriter
	udp6Batch  udpio.OOBPacketBatchWriter
	port       uint16
}

const internalPortAttempts = 4

// Read in the host namespace. An Android delivery namespace can have an
// empty reserved list even when explicit binds are restricted by the host.
func reservedPortFilter(value string) func(uint16) bool {
	ranges := strings.Split(strings.TrimSpace(value), ",")
	for index, item := range ranges {
		start, end, found := strings.Cut(item, "-")
		if !found {
			end = start
		}
		ranges[index] = start + ":" + end
	}
	ports, err := parsePortRanges("ip_local_reserved_ports", nil, ranges)
	if err != nil {
		return nil
	}
	return func(port uint16) bool {
		for _, r := range ports {
			if port < r.Start {
				return false
			}
			if port <= r.End {
				return true
			}
		}
		return false
	}
}

func (s *internalListenerSet) start(
	enableTCP bool,
	enableUDP bool,
	enableIPv4 bool,
	enableIPv6 bool,
	newListener func(network string, ipv6 bool, port uint16) *listener.Listener,
	register ...func(*listener.Listener) (func() error, error),
) error {
	var reserved func(uint16) bool
	if runtime.GOOS == "android" && (enableTCP && enableUDP || enableIPv4 && enableIPv6) {
		if value, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_reserved_ports"); err == nil {
			reserved = reservedPortFilter(string(value))
		}
	}
	return s.startWithFilter(enableTCP, enableUDP, enableIPv4, enableIPv6, newListener, reserved, register...)
}

func (s *internalListenerSet) startWithFilter(
	enableTCP bool,
	enableUDP bool,
	enableIPv4 bool,
	enableIPv6 bool,
	newListener func(network string, ipv6 bool, port uint16) *listener.Listener,
	reserved func(uint16) bool,
	register ...func(*listener.Listener) (func() error, error),
) error {
	s.access.Lock()
	defer s.access.Unlock()
	if !s.isClosedLocked() || s.port != 0 {
		return E.New("internal eBPF listeners are already started")
	}
	type listenerSpec struct {
		network string
		ipv6    bool
		target  **listener.Listener
	}
	var specs []listenerSpec
	if enableIPv4 {
		if enableTCP {
			specs = append(specs, listenerSpec{N.NetworkTCP, false, &s.tcp4})
		}
		if enableUDP {
			specs = append(specs, listenerSpec{N.NetworkUDP, false, &s.udp4})
		}
	}
	if enableIPv6 {
		if enableTCP {
			specs = append(specs, listenerSpec{N.NetworkTCP, true, &s.tcp6})
		}
		if enableUDP {
			specs = append(specs, listenerSpec{N.NetworkUDP, true, &s.udp6})
		}
	}
	startGroup := func() (bool, error) {
		for _, spec := range specs {
			current := newListener(spec.network, spec.ipv6, s.port)
			if err := current.Start(); err != nil {
				closeErr := common.Close(current)
				return closeErr == nil && s.port != 0 && errors.Is(err, syscall.EADDRINUSE), E.Errors(err, closeErr)
			}
			if len(register) > 0 && register[0] != nil {
				unregister, err := register[0](current)
				if err != nil {
					return false, E.Errors(err, common.Close(current))
				}
				if unregister != nil {
					s.unregister = append(s.unregister, unregister)
				}
			}
			// Publish only a fully started and registered listener. On failure the
			// caller can retry startup without retaining a closed listener slot.
			*spec.target = current
			if spec.network == N.NetworkUDP {
				batchWriter, created := udpio.NewOOBPacketBatchWriter(current.UDPConn(), spec.ipv6)
				if created {
					if spec.ipv6 {
						s.udp6Batch = batchWriter
					} else {
						s.udp4Batch = batchWriter
					}
				}
			}
			if s.port == 0 {
				var address net.Addr
				if spec.network == N.NetworkTCP {
					address = current.TCPListener().Addr()
				} else {
					address = current.UDPConn().LocalAddr()
				}
				s.port = M.SocksaddrFromNet(address).Port
				if s.port == 0 {
					return false, E.New("internal eBPF listener selected an invalid port")
				}
				if reserved != nil && reserved(s.port) {
					return true, E.New("internal eBPF listener selected reserved port ", s.port)
				}
			}
		}
		if s.port == 0 {
			return false, E.New("internal eBPF listener has no enabled address family or protocol")
		}
		return false, nil
	}
	for attempt := 1; ; attempt++ {
		retry, err := startGroup()
		if err == nil {
			return nil
		}
		closeErr := s.closeLocked()
		if !retry || closeErr != nil || attempt == internalPortAttempts {
			return E.Errors(err, closeErr)
		}
	}
}

func (s *internalListenerSet) close() error {
	s.access.Lock()
	defer s.access.Unlock()
	return s.closeLocked()
}

func (s *internalListenerSet) closeLocked() error {
	listeners := []*listener.Listener{s.tcp4, s.tcp6, s.udp4, s.udp6}
	s.tcp4 = nil
	s.tcp6 = nil
	s.udp4 = nil
	s.udp6 = nil
	s.udp4Batch = nil
	s.udp6Batch = nil
	s.port = 0
	var closeErr error
	for index := len(s.unregister) - 1; index >= 0; index-- {
		closeErr = E.Errors(closeErr, s.unregister[index]())
	}
	s.unregister = nil
	for _, current := range listeners {
		if current != nil {
			closeErr = E.Errors(closeErr, common.Close(current))
		}
	}
	return closeErr
}

func (s *internalListenerSet) isClosed() bool {
	s.access.RLock()
	defer s.access.RUnlock()
	return s.isClosedLocked()
}

func (s *internalListenerSet) isClosedLocked() bool {
	return s.tcp4 == nil && s.tcp6 == nil && s.udp4 == nil && s.udp6 == nil
}

func (s *internalListenerSet) selectedPort() uint16 {
	s.access.RLock()
	defer s.access.RUnlock()
	return s.port
}

func (s *internalListenerSet) udpReadDiagnostics(prefix string) []adapter.EBPFUDPReceiveDiagnostics {
	s.access.RLock()
	defer s.access.RUnlock()
	result := make([]adapter.EBPFUDPReceiveDiagnostics, 0, 2)
	appendListener := func(family string, current *listener.Listener) {
		if current == nil {
			return
		}
		diagnostics, loaded := current.UDPReadDiagnostics()
		if !loaded {
			return
		}
		result = append(result, adapter.EBPFUDPReceiveDiagnostics{
			Listener:         prefix + "/" + family,
			GROEnabled:       diagnostics.GROEnabled,
			BatchSize:        diagnostics.BatchSize,
			ReadBuffer:       diagnostics.ReadBuffer,
			KernelDrops:      diagnostics.KernelDrops,
			ReadBatches:      diagnostics.ReadBatches,
			FullBatches:      diagnostics.FullBatches,
			MaxBatch:         diagnostics.MaxBatch,
			PartialBatches:   diagnostics.PartialBatches,
			ReceivedMessages: diagnostics.ReceivedMessages,
			Datagrams:        diagnostics.Datagrams,
			GROPackets:       diagnostics.GROPackets,
			GROSegments:      diagnostics.GROSegments,
			Truncated:        diagnostics.Truncated,
		})
	}
	appendListener("udp4", s.udp4)
	appendListener("udp6", s.udp6)
	return result
}

func (s *internalListenerSet) registerTCListeners(backend *commonEBPF.TCBackend) error {
	s.access.RLock()
	defer s.access.RUnlock()
	for _, registration := range []struct {
		ipv6     bool
		listener net.Listener
	}{
		{false, listenerTCP(s.tcp4)},
		{true, listenerTCP(s.tcp6)},
	} {
		if registration.listener == nil {
			continue
		}
		conn, loaded := registration.listener.(syscall.Conn)
		if !loaded {
			return E.New("TC eBPF TCP listener does not expose syscall.Conn")
		}
		raw, err := conn.SyscallConn()
		if err != nil {
			return err
		}
		var registerErr error
		if err = raw.Control(func(fd uintptr) {
			registerErr = backend.RegisterTCPListener(registration.ipv6, int(fd))
		}); err != nil {
			return err
		}
		if registerErr != nil {
			return registerErr
		}
	}
	for _, registration := range []struct {
		ipv6     bool
		listener *net.UDPConn
	}{
		{false, udpConn(s.udp4)},
		{true, udpConn(s.udp6)},
	} {
		if registration.listener == nil {
			continue
		}
		raw, err := registration.listener.SyscallConn()
		if err != nil {
			return err
		}
		var registerErr error
		if err = raw.Control(func(fd uintptr) {
			registerErr = backend.RegisterUDPListener(registration.ipv6, int(fd))
		}); err != nil {
			return err
		}
		if registerErr != nil {
			return registerErr
		}
	}
	return nil
}

func udpConn(current *listener.Listener) *net.UDPConn {
	if current == nil {
		return nil
	}
	return current.UDPConn()
}

func listenerTCP(current *listener.Listener) net.Listener {
	if current == nil {
		return nil
	}
	return current.TCPListener()
}

func (s *internalListenerSet) writeUDP(payload, packetInfo []byte, client netip.AddrPort, source netip.Addr) error {
	s.access.RLock()
	defer s.access.RUnlock()
	current := s.udp4
	if source.Is6() {
		current = s.udp6
	}
	if current == nil {
		return E.New("eBPF UDP redirect listener is unavailable for ", source)
	}
	_, _, err := current.UDPConn().WriteMsgUDPAddrPort(payload, packetInfo, client)
	return udpio.DatagramWriteResult(err)
}

func (s *internalListenerSet) writeUDPBatch(scratch *udpListenerBatchScratch, rejected udpReplyRejected) error {
	if len(scratch.ipv4.buffers)+len(scratch.ipv6.buffers) == 0 {
		return rejected.err()
	}
	s.access.RLock()
	defer s.access.RUnlock()
	writeGroup := func(group *udpListenerBatchGroup, current *listener.Listener, batchWriter udpio.OOBPacketBatchWriter) error {
		if len(group.buffers) == 0 {
			return nil
		}
		if current == nil {
			buf.ReleaseMulti(group.buffers)
			return E.New("eBPF UDP redirect listener is unavailable for batch address family")
		}
		if batchWriter != nil {
			return batchWriter.WriteOOBPacketBatch(group.buffers, group.packetInfos, group.destinations)
		}
		defer buf.ReleaseMulti(group.buffers)
		var drops udpio.DatagramWriteDrops
		for index, buffer := range group.buffers {
			if _, _, err := current.UDPConn().WriteMsgUDPAddrPort(buffer.Bytes(), group.packetInfos[index], group.destinations[index].AddrPort()); err != nil {
				if drops.Add(err) {
					continue
				}
				return errors.Join(drops.Err(), err)
			}
		}
		return drops.Err()
	}
	return errors.Join(
		writeGroup(&scratch.ipv4, s.udp4, s.udp4Batch),
		writeGroup(&scratch.ipv6, s.udp6, s.udp6Batch),
		rejected.err(),
	)
}

func (s *internalListenerSet) String() string {
	s.access.RLock()
	defer s.access.RUnlock()
	var listeners []string
	if s.tcp4 != nil {
		listeners = append(listeners, "tcp4="+s.tcp4.TCPListener().Addr().String())
	}
	if s.tcp6 != nil {
		listeners = append(listeners, "tcp6="+s.tcp6.TCPListener().Addr().String())
	}
	if s.udp4 != nil {
		listeners = append(listeners, "udp4="+s.udp4.UDPConn().LocalAddr().String())
	}
	if s.udp6 != nil {
		listeners = append(listeners, "udp6="+s.udp6.UDPConn().LocalAddr().String())
	}
	return strings.Join(listeners, ", ")
}
