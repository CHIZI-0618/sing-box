//go:build with_ebpf && (linux || android)

package ebpf

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/pipe"
	"github.com/sagernet/sing/contrab/freelru"
	"github.com/sagernet/sing/contrab/maphash"
)

type udpNATPrepareFunc func(
	key udpSessionKey,
	source M.Socksaddr,
	destination M.Socksaddr,
	userData any,
) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc)

// udpNATService is local to the eBPF inbound because its session identity is
// kernel-flow-specific. A source address alone is ambiguous across socket
// cookies, ingress interfaces, and local/shared data planes.
type udpNATService struct {
	memoryPressure                 func() tun.MemoryPressure
	cache                          *freelru.Cache[udpSessionKey, *udpNATConn]
	cacheAccess                    sync.Mutex
	handler                        N.UDPConnectionHandlerEx
	prepare                        udpNATPrepareFunc
	timeout                        time.Duration
	cleanup                        *udpNATCleanupQueue
	cleanupDone                    chan struct{}
	cleanupWait                    sync.WaitGroup
	releaseAccess                  sync.Mutex
	releaseConnections             map[uint64]*udpNATConn
	pendingReleases                map[uint64]time.Time
	queueDrops                     atomic.Uint64
	queueDepth                     atomic.Int64
	queuedBytes                    atomic.Int64
	writeCalls                     atomic.Uint64
	writeBatches                   atomic.Uint64
	writePackets                   atomic.Uint64
	createdSessions                atomic.Uint64
	sendBusyDrops                  atomic.Uint64
	sendTooLargeDrops              atomic.Uint64
	replyRejectedDrops             atomic.Uint64
	socketReleaseEvents            atomic.Uint64
	socketReleaseMatched           atomic.Uint64
	pendingReleaseCapacityRejected atomic.Uint64
	closed                         atomic.Bool
	closeOnce                      sync.Once
	startAccess                    sync.Mutex
	started                        bool
}

// Keep the per-session budget aligned with the minimum UDP receive budget used
// by sing-tun. Unlike the old packet-count channel, this bounds actual memory
// retained by burst traffic and also applies a service-wide limit.
const (
	udpNATSessionQueueLimit = 212992
	udpNATServiceQueueLimit = 32 << 20
)

// newIdleUDPNATService builds the service without its cleanup goroutine, so an
// inbound can be constructed and closed, as for a configuration check, without
// leaving a goroutine behind. start launches the goroutine once the inbound
// has registered its cleanup with the lifecycle scope.
func newIdleUDPNATService(
	handler N.UDPConnectionHandlerEx,
	prepare udpNATPrepareFunc,
	timeout time.Duration,
) *udpNATService {
	if timeout == 0 {
		panic("invalid timeout")
	}
	cache := common.Must1(freelru.New[udpSessionKey, *udpNATConn](
		1024,
		maphash.NewHasher[udpSessionKey]().Hash32,
		false,
	))
	cache.SetLifetime(timeout)
	cache.SetHealthCheck(func(_ udpSessionKey, conn *udpNATConn) bool {
		select {
		case <-conn.doneChan:
			return false
		default:
			return true
		}
	})
	service := &udpNATService{
		cache:              cache,
		handler:            handler,
		prepare:            prepare,
		timeout:            timeout,
		cleanupDone:        make(chan struct{}),
		releaseConnections: make(map[uint64]*udpNATConn),
		pendingReleases:    make(map[uint64]time.Time),
	}
	service.cleanup = newUDPNATCleanupQueue(service)
	cache.SetOnEvict(func(_ udpSessionKey, conn *udpNATConn) {
		conn.closeFromCache()
	})
	return service
}

func (s *udpNATService) start(pressure func() tun.MemoryPressure) {
	s.startAccess.Lock()
	defer s.startAccess.Unlock()
	if s.started || s.closed.Load() {
		return
	}
	s.memoryPressure = pressure
	s.started = true
	s.cleanupWait.Add(1)
	go s.cleanupLoop()
}

func (s *udpNATService) NewPacket(
	key udpSessionKey,
	bufferSlices [][]byte,
	source M.Socksaddr,
	destination M.Socksaddr,
	userData any,
) {
	conn, loaded := s.connection(key, source, destination, userData)
	if !loaded {
		return
	}
	conn.newPacket(bufferSlices, destination)
}

// NewPacketBuffer takes ownership of buffer, including when preparing the
// connection fails or its receive queue is full.
func (s *udpNATService) NewPacketBuffer(
	key udpSessionKey,
	buffer *buf.Buffer,
	source M.Socksaddr,
	destination M.Socksaddr,
	userData any,
) {
	conn, loaded := s.connection(key, source, destination, userData)
	if !loaded {
		buffer.Release()
		return
	}
	conn.newPacketBuffer(buffer, destination)
}

// NewPacketBufferBatch takes ownership of all buffers. One cache lookup and
// one set of connection locks serves a contiguous ingress batch for the same
// kernel flow identity while preserving each datagram destination.
func (s *udpNATService) NewPacketBufferBatch(
	key udpSessionKey,
	buffers []*buf.Buffer,
	source M.Socksaddr,
	destinations []M.Socksaddr,
	userData any,
) {
	if len(buffers) == 0 {
		return
	}
	if len(buffers) != len(destinations) {
		buf.ReleaseMulti(buffers)
		return
	}
	conn, loaded := s.connection(key, source, destinations[0], userData)
	if !loaded {
		buf.ReleaseMulti(buffers)
		return
	}
	conn.newPacketBufferBatch(buffers, destinations)
}

func (s *udpNATService) connection(
	key udpSessionKey,
	source M.Socksaddr,
	destination M.Socksaddr,
	userData any,
) (*udpNATConn, bool) {
	s.cacheAccess.Lock()
	defer s.cacheAccess.Unlock()
	if s.closed.Load() {
		return nil, false
	}
	var (
		newContext context.Context
	)
	conn, updated, loaded := s.cache.GetAndRefreshOrAdd(key, func() (*udpNATConn, bool) {
		ok, ctx, writer, onClose := s.prepare(key, source, destination, userData)
		if !ok {
			return nil, false
		}
		newConn := &udpNATConn{
			service:      s,
			cache:        s.cache,
			key:          key,
			writer:       writer,
			timeout:      s.timeout,
			localAddr:    source,
			packetSignal: make(chan struct{}, 1),
			doneChan:     make(chan struct{}),
			readDeadline: pipe.MakeDeadline(),
			onClose:      onClose,
		}
		newConn.cleanupEntry = &udpNATCleanupEntry{
			conn:  newConn,
			index: -1,
		}
		newContext = ctx
		return newConn, true
	})
	if !loaded {
		return nil, false
	}
	if s.closed.Load() {
		s.cache.Remove(key)
		if !updated {
			conn.handleClose(net.ErrClosed)
		}
		return nil, false
	}
	if !updated {
		s.createdSessions.Add(1)
		if !s.registerReleaseConnection(conn) {
			s.cache.Remove(key)
			conn.handleClose(net.ErrClosed)
			return nil, false
		}
		s.cleanup.addOrUpdate(conn.cleanupEntry, time.Now().Add(s.timeout))
		if conn.isClosed() {
			s.cache.Remove(key)
			conn.handleClose(net.ErrClosed)
			return nil, false
		}
		go s.handler.NewPacketConnectionEx(newContext, conn, source, destination, conn.handleClose)
	}
	return conn, loaded
}

func (s *udpNATService) Purge() {
	if s != nil {
		s.cacheAccess.Lock()
		defer s.cacheAccess.Unlock()
		s.cache.Purge()
	}
}

func (s *udpNATService) Close() error {
	if s == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		s.startAccess.Lock()
		s.closed.Store(true)
		s.startAccess.Unlock()
		close(s.cleanupDone)
		s.cleanupWait.Wait()
		s.cacheAccess.Lock()
		s.cache.Purge()
		s.cacheAccess.Unlock()
		s.cleanup.clear()
		s.releaseAccess.Lock()
		clear(s.releaseConnections)
		clear(s.pendingReleases)
		s.releaseAccess.Unlock()
	})
	return nil
}

func (s *udpNATService) diagnostics() UDPNATDiagnostics {
	if s == nil {
		return UDPNATDiagnostics{}
	}
	metrics := s.cache.Metrics()
	// Diagnostics may also run before service startup.
	s.startAccess.Lock()
	limit := s.backlogLimit()
	s.startAccess.Unlock()
	return UDPNATDiagnostics{
		ActiveSessions:    s.cache.Len(),
		CreatedSessions:   s.createdSessions.Load(),
		CapacityEvictions: metrics.Evictions,
		QueueDrops:        s.queueDrops.Load(),
		QueueDepth:        max(s.queueDepth.Load(), 0),
		// QueueCapacity is retained for wire compatibility; queue admission is
		// byte-based now, so it has no packet-count limit.
		QueueCapacity:                  0,
		QueueBytes:                     max(s.queuedBytes.Load(), 0),
		QueueByteCapacity:              limit,
		WriteCalls:                     s.writeCalls.Load(),
		WriteBatches:                   s.writeBatches.Load(),
		WritePackets:                   s.writePackets.Load(),
		SendBusyDrops:                  s.sendBusyDrops.Load(),
		SendTooLargeDrops:              s.sendTooLargeDrops.Load(),
		ReplyRejectedDrops:             s.replyRejectedDrops.Load(),
		SocketReleaseEvents:            s.socketReleaseEvents.Load(),
		SocketReleaseMatched:           s.socketReleaseMatched.Load(),
		PendingReleaseCapacityRejected: s.pendingReleaseCapacityRejected.Load(),
	}
}
