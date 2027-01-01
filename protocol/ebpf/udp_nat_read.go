//go:build with_ebpf && (linux || android)

package ebpf

import (
	"context"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func (c *udpNATConn) InitializeReadWaiter(options N.ReadWaitOptions) bool {
	c.handlerAccess.Lock()
	c.readWaitOptions = options
	c.handlerAccess.Unlock()
	return false
}

func (c *udpNATConn) WaitReadPacket() (*buf.Buffer, M.Socksaddr, error) {
	packet, err := c.waitPacket(context.Background(), time.Time{})
	if err != nil {
		return nil, M.Socksaddr{}, err
	}
	c.handlerAccess.RLock()
	options := c.readWaitOptions
	c.handlerAccess.RUnlock()
	return options.Copy(packet.buffer), packet.destination, nil
}

func (c *udpNATConn) CreatePacketBatchReadWaiter() (N.PacketBatchReadWaiter, bool) {
	return c, true
}

func (c *udpNATConn) WaitReadPackets() ([]*buf.Buffer, []M.Socksaddr, error) {
	first, err := c.waitPacket(context.Background(), time.Time{})
	if err != nil {
		return nil, nil, err
	}
	c.handlerAccess.RLock()
	options := c.readWaitOptions
	c.handlerAccess.RUnlock()
	batchSize := options.BatchSize
	if batchSize <= 0 {
		batchSize = 1
	}
	c.packetAccess.Lock()
	count := min(batchSize, 1+len(c.packetQueue)-c.packetHead)
	buffers := make([]*buf.Buffer, 1, count)
	destinations := make([]M.Socksaddr, 1, count)
	buffers[0], destinations[0] = first.buffer, first.destination
	for len(buffers) < count {
		packet, loaded := c.dequeuePacketLocked()
		if !loaded {
			break
		}
		buffers = append(buffers, packet.buffer)
		destinations = append(destinations, packet.destination)
	}
	c.packetAccess.Unlock()
	for index := range buffers {
		buffers[index] = options.Copy(buffers[index])
	}
	return buffers, destinations, nil
}
