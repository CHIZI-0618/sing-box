//go:build with_ebpf && (linux || android)

package ebpf

import (
	"context"
	"io"
	"os"
	"time"
	"unsafe"

	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func (c *udpNATConn) newPacket(bufferSlices [][]byte, destination M.Socksaddr) {
	c.handlerAccess.RLock()
	readWaitOptions := c.readWaitOptions
	handler := c.handler
	dataLen := 0
	for _, bufferSlice := range bufferSlices {
		dataLen += len(bufferSlice)
	}
	buffer := readWaitOptions.NewBufferSize(dataLen)
	for _, bufferSlice := range bufferSlices {
		_, _ = buffer.Write(bufferSlice)
	}
	readWaitOptions.PostReturn(buffer)
	if handler != nil {
		c.handlerAccess.RUnlock()
		if c.isClosed() {
			buffer.Release()
			return
		}
		handler.NewPacketEx(buffer, destination)
		return
	}
	c.packetAccess.Lock()
	select {
	case <-c.doneChan:
		c.packetAccess.Unlock()
		c.handlerAccess.RUnlock()
		buffer.Release()
		return
	default:
	}
	c.enqueuePacketLocked(buffer, destination)
	c.packetAccess.Unlock()
	c.handlerAccess.RUnlock()
}

func (c *udpNATConn) newPacketBuffer(buffer *buf.Buffer, destination M.Socksaddr) {
	c.handlerAccess.RLock()
	handler := c.handler
	if handler != nil {
		buffer = c.readWaitOptions.Copy(buffer)
		c.handlerAccess.RUnlock()
		if c.isClosed() {
			buffer.Release()
			return
		}
		handler.NewPacketEx(buffer, destination)
		return
	}
	c.packetAccess.Lock()
	select {
	case <-c.doneChan:
		c.packetAccess.Unlock()
		c.handlerAccess.RUnlock()
		buffer.Release()
		return
	default:
	}
	c.enqueuePacketLocked(buffer, destination)
	c.packetAccess.Unlock()
	c.handlerAccess.RUnlock()
}

func (c *udpNATConn) newPacketBufferBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) {
	c.handlerAccess.RLock()
	handler := c.handler
	if handler != nil {
		for index, buffer := range buffers {
			buffers[index] = c.readWaitOptions.Copy(buffer)
		}
		c.handlerAccess.RUnlock()
		if c.isClosed() {
			buf.ReleaseMulti(buffers)
			return
		}
		for index, buffer := range buffers {
			handler.NewPacketEx(buffer, destinations[index])
		}
		return
	}
	c.packetAccess.Lock()
	select {
	case <-c.doneChan:
		c.packetAccess.Unlock()
		c.handlerAccess.RUnlock()
		buf.ReleaseMulti(buffers)
		return
	default:
	}
	// Growing a full batch one packet at a time can overshoot the
	// retention limit and discard the queue on every drain. Size an
	// empty queue for this batch without increasing the retained bound.
	if n := len(buffers); n > 1 && n <= udpNATRetainedQueueSlots && len(c.packetQueue) == 0 && cap(c.packetQueue) < n {
		c.packetQueue = make([]udpNATPacket, 0, n)
	}
	for index, buffer := range buffers {
		c.enqueuePacketLocked(buffer, destinations[index])
	}
	c.packetAccess.Unlock()
	c.handlerAccess.RUnlock()
}

// enqueuePacketLocked requires handlerAccess read-locked and packetAccess
// locked. Account for the retained allocation, including zero-length packets.
func (c *udpNATConn) enqueuePacketLocked(buffer *buf.Buffer, destination M.Socksaddr) {
	packet := udpNATPacket{buffer: buffer, destination: destination}
	cost := packet.memoryCost()
	if c.queuedBytes+cost > udpNATSessionQueueLimit || !c.service.reserveQueueBytes(cost, c.queuedBytes == 0) {
		c.service.queueDrops.Add(1)
		buffer.Release()
		return
	}
	c.queuedBytes += cost
	c.packetQueue = append(c.packetQueue, packet)
	c.service.queueDepth.Add(1)
	select {
	case c.packetSignal <- struct{}{}:
	default:
	}
}

// dequeuePacketLocked releases the reservation before Copy or a handler can
// release/replace the buffer. No buffer owned by a reader is inspected again.
func (c *udpNATConn) dequeuePacketLocked() (udpNATPacket, bool) {
	if c.packetHead == len(c.packetQueue) {
		return udpNATPacket{}, false
	}
	c.firstRead = true
	packet := c.packetQueue[c.packetHead]
	c.packetQueue[c.packetHead] = udpNATPacket{}
	c.packetHead++
	if c.packetHead == len(c.packetQueue) {
		if cap(c.packetQueue) > udpNATRetainedQueueSlots {
			c.packetQueue = nil
		} else {
			c.packetQueue = c.packetQueue[:0]
		}
		c.packetHead = 0
	} else if c.packetHead >= len(c.packetQueue)/2 {
		remaining := copy(c.packetQueue, c.packetQueue[c.packetHead:])
		clear(c.packetQueue[remaining:])
		c.packetQueue = c.packetQueue[:remaining]
		c.packetHead = 0
	}
	cost := packet.memoryCost()
	c.queuedBytes -= cost
	c.service.queuedBytes.Add(-cost)
	c.service.queueDepth.Add(-1)
	return packet, true
}

const udpNATRetainedQueueSlots = 64

type udpNATPacket struct {
	buffer      *buf.Buffer
	destination M.Socksaddr
}

func (p udpNATPacket) memoryCost() int64 {
	backingCap := p.buffer.Start() + cap(p.buffer.Bytes())
	if rawCap := p.buffer.RawCap(); rawCap > backingCap {
		backingCap = rawCap
	}
	return int64(backingCap) + int64(unsafe.Sizeof(p)) + int64(unsafe.Sizeof(*p.buffer))
}

// ReadCachedPacket transfers only the first queued datagram. Both routing
// and DNS drain cached readers until nil, so exposing the live queue here
// would let sustained traffic delay forwarding and bypass the queue budget.
func (c *udpNATConn) ReadCachedPacket() *N.PacketBuffer {
	c.packetAccess.Lock()
	if c.firstRead {
		c.packetAccess.Unlock()
		return nil
	}
	packet, ok := c.dequeuePacketLocked()
	c.packetAccess.Unlock()
	if !ok {
		return nil
	}
	cached := N.NewPacketBuffer()
	cached.Buffer, cached.Destination = packet.buffer, packet.destination
	return cached
}

func (c *udpNATConn) ReadPacketContext(ctx context.Context, deadline time.Time) (*buf.Buffer, M.Socksaddr, error) {
	packet, err := c.waitPacket(ctx, deadline)
	return packet.buffer, packet.destination, err
}

func (c *udpNATConn) waitPacket(ctx context.Context, deadline time.Time) (udpNATPacket, error) {
	var timeout <-chan time.Time
	for {
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			return udpNATPacket{}, os.ErrDeadlineExceeded
		}
		select {
		case <-ctx.Done():
			return udpNATPacket{}, context.Cause(ctx)
		case <-c.readDeadline.Wait():
			return udpNATPacket{}, os.ErrDeadlineExceeded
		default:
		}
		c.packetAccess.Lock()
		packet, loaded := c.dequeuePacketLocked()
		c.packetAccess.Unlock()
		if loaded {
			return packet, nil
		}
		// A ready first packet needs neither a timer nor a reader goroutine.
		if timeout == nil && !deadline.IsZero() {
			timer := time.NewTimer(time.Until(deadline))
			defer timer.Stop()
			timeout = timer.C
		}
		select {
		case <-timeout:
			return udpNATPacket{}, os.ErrDeadlineExceeded
		case <-ctx.Done():
			return udpNATPacket{}, context.Cause(ctx)
		case <-c.packetSignal:
		case <-c.doneChan:
			return udpNATPacket{}, io.ErrClosedPipe
		case <-c.readDeadline.Wait():
			return udpNATPacket{}, os.ErrDeadlineExceeded
		}
	}
}

// Match sing-tun pressure levels for backlog admission. An empty session
// can still make progress under pressure, subject to both hard byte limits.
func (s *udpNATService) backlogLimit() int64 {
	if s.memoryPressure != nil {
		switch s.memoryPressure() {
		case tun.MemoryPressureWarning:
			return udpNATServiceQueueLimit / 2
		case tun.MemoryPressureCritical:
			return 0
		}
	}
	return udpNATServiceQueueLimit
}

func (s *udpNATService) reserveQueueBytes(cost int64, empty bool) bool {
	limit := int64(udpNATServiceQueueLimit)
	if !empty {
		limit = s.backlogLimit()
	}
	for {
		current := s.queuedBytes.Load()
		if cost < 0 || current > limit-cost {
			return false
		}
		if s.queuedBytes.CompareAndSwap(current, current+cost) {
			return true
		}
	}
}
