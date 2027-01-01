//go:build with_ebpf && (linux || android)

package ebpf

import (
	"context"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/canceler"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/pipe"
	"github.com/sagernet/sing/contrab/freelru"
)

type udpNATConn struct {
	service *udpNATService
	cache   *freelru.Cache[udpSessionKey, *udpNATConn]
	key     udpSessionKey
	writer  N.PacketWriter
	// timeout is the configured idle interval, protected by cacheAccess.
	timeout         time.Duration
	localAddr       M.Socksaddr
	handlerAccess   sync.RWMutex
	handler         N.UDPHandlerEx
	packetAccess    sync.Mutex
	packetQueue     []udpNATPacket
	packetHead      int
	firstRead       bool
	packetSignal    chan struct{}
	queuedBytes     int64
	closeOnce       sync.Once
	doneChan        chan struct{}
	readDeadline    pipe.Deadline
	readWaitOptions N.ReadWaitOptions
	cleanupEntry    *udpNATCleanupEntry
	onClose         N.CloseHandlerFunc
	cleanupOnce     sync.Once
}

var (
	_ N.PacketConn                 = (*udpNATConn)(nil)
	_ canceler.PacketConn          = (*udpNATConn)(nil)
	_ N.CachedPacketReader         = (*udpNATConn)(nil)
	_ N.PacketBatchReadWaitCreator = (*udpNATConn)(nil)
	_ N.PacketBatchWriteCreator    = (*udpNATConn)(nil)
)

func (c *udpNATConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	packet, err := c.waitPacket(context.Background(), time.Time{})
	if err != nil {
		return M.Socksaddr{}, err
	}
	defer packet.buffer.Release()
	if buffer.IsFull() || (packet.buffer != nil && packet.buffer.Len() > buffer.FreeLen()) {
		err = io.ErrShortBuffer
	} else if packet.buffer != nil {
		_, err = buffer.Write(packet.buffer.Bytes())
	}
	return packet.destination, err
}

// Refresh the expected cache generation and its LRU position together. The
// cleanup heap is intentionally left alone: its next check observes the new
// lifetime, just as it does for uplink activity.
func (c *udpNATConn) refresh() {
	c.service.cacheAccess.Lock()
	defer c.service.cacheAccess.Unlock()
	if !c.service.closed.Load() && !c.isClosed() {
		c.cache.UpdateLifetime(c.key, c, c.timeout)
	}
}

func (c *udpNATConn) SetHandler(handler N.UDPHandlerEx) {
	c.handlerAccess.Lock()
	c.packetAccess.Lock()
	select {
	case <-c.doneChan:
		c.packetAccess.Unlock()
		c.handlerAccess.Unlock()
		_ = common.Close(handler)
		return
	default:
	}
	c.handler = handler
	c.readWaitOptions = N.NewReadWaitOptions(nil, handler)
	readWaitOptions := c.readWaitOptions
	queuedPackets := c.packetQueue[c.packetHead:]
	c.service.queuedBytes.Add(-c.queuedBytes)
	c.service.queueDepth.Add(-int64(len(queuedPackets)))
	c.queuedBytes = 0
	c.packetQueue = nil
	c.packetHead = 0
	c.packetAccess.Unlock()
	c.handlerAccess.Unlock()
	for _, packet := range queuedPackets {
		if c.isClosed() {
			packet.buffer.Release()
			continue
		}
		handler.NewPacketEx(readWaitOptions.Copy(packet.buffer), packet.destination)
	}
}

func (c *udpNATConn) Timeout() time.Duration {
	c.service.cacheAccess.Lock()
	defer c.service.cacheAccess.Unlock()
	return c.timeout
}

func (c *udpNATConn) SetTimeout(timeout time.Duration) bool {
	c.service.cacheAccess.Lock()
	defer c.service.cacheAccess.Unlock()
	if timeout < 0 || c.service.closed.Load() || c.isClosed() {
		return false
	}
	updated := c.cache.UpdateLifetime(c.key, c, timeout)
	if !updated {
		return false
	}
	c.timeout = timeout
	if timeout == 0 {
		c.service.cleanup.remove(c.cleanupEntry)
	} else {
		c.service.cleanup.addOrUpdate(c.cleanupEntry, time.Now().Add(timeout))
	}
	return true
}

func (c *udpNATConn) Close() error {
	c.close()
	if !c.service.closed.Load() {
		c.service.cacheAccess.Lock()
		c.service.cleanup.addOrUpdate(c.cleanupEntry, time.Now())
		c.service.cacheAccess.Unlock()
	}
	return nil
}

func (c *udpNATConn) close() {
	c.closeOnce.Do(func() {
		c.service.unregisterReleaseConnection(c)
		c.handlerAccess.Lock()
		c.packetAccess.Lock()
		for {
			packet, loaded := c.dequeuePacketLocked()
			if !loaded {
				break
			}
			packet.buffer.Release()
		}
		c.packetQueue = nil
		handler := c.handler
		close(c.doneChan)
		c.packetAccess.Unlock()
		c.handlerAccess.Unlock()
		_ = common.Close(handler)
	})
}

func (c *udpNATConn) closeFromCache() {
	c.close()
	c.service.cleanup.remove(c.cleanupEntry)
	c.handleClose(net.ErrClosed)
}

// handleClose owns the cleanup callback passed to the downstream handler. The
// cache can evict a connection before the handler gets a chance to close it,
// so eviction must run the same callback. Once also protects the normal
// handler-close path from repeating map cleanup.
func (c *udpNATConn) handleClose(err error) {
	c.cleanupOnce.Do(func() {
		// Stop packet admission before retiring state. Otherwise a packet can
		// recreate client state in the gap between onClose and Close, leaving
		// kernel references without a live NAT session to own them.
		c.close()
		if c.onClose != nil {
			c.onClose(err)
		}
	})
}

func (c *udpNATConn) isClosed() bool {
	select {
	case <-c.doneChan:
		return true
	default:
		return false
	}
}

func (c *udpNATConn) LocalAddr() net.Addr {
	return c.localAddr
}

func (c *udpNATConn) RemoteAddr() net.Addr {
	return M.Socksaddr{}
}

func (c *udpNATConn) SetDeadline(time.Time) error {
	return os.ErrInvalid
}

func (c *udpNATConn) SetReadDeadline(deadline time.Time) error {
	c.readDeadline.Set(deadline)
	return nil
}

func (c *udpNATConn) SetWriteDeadline(time.Time) error {
	return os.ErrInvalid
}

func (c *udpNATConn) Upstream() any {
	return c.writer
}
