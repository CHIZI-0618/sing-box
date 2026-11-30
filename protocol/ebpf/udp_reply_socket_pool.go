//go:build with_ebpf && (linux || android)

package ebpf

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	ebpfRuntime "github.com/CHIZI-0618/sing-ebpf/runtime"
	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"
)

const (
	udpReplySocketCapacity    = 4096
	udpReplySocketIdleTimeout = 5 * time.Minute
	udpReplySocketInUseRetry  = time.Second
)

var errUDPReplySocketCapacity = ebpfRuntime.ErrDeadlinePoolCapacity

type udpReplySocketEntry struct {
	conn    *net.UDPConn
	writer  N.PacketBatchWriter
	cleanup func()
}

type udpReplySocketPool struct {
	once        sync.Once
	pool        *ebpfRuntime.DeadlinePool[netip.AddrPort, *udpReplySocketEntry]
	capacity    int64
	idleTimeout time.Duration
}

type udpReplySocketPoolSnapshot struct {
	Count            int64 `json:"count"`
	Peak             int64 `json:"peak"`
	Evicted          int64 `json:"evicted"`
	CapacityRejected int64 `json:"capacity_rejected"`
}

func (p *udpReplySocketPool) initialize() {
	p.once.Do(func() {
		capacity := p.capacity
		if capacity <= 0 {
			capacity = udpReplySocketCapacity
		}
		idleTimeout := p.idleTimeout
		if idleTimeout <= 0 {
			idleTimeout = udpReplySocketIdleTimeout
		}
		p.pool = ebpfRuntime.NewDeadlinePool(ebpfRuntime.DeadlinePoolConfig[netip.AddrPort, *udpReplySocketEntry]{
			Capacity:    capacity,
			Shards:      udpClientShardCount,
			IdleTimeout: idleTimeout,
			InUseRetry:  min(idleTimeout, udpReplySocketInUseRetry),
			Shard:       shardIndexForAddrPort,
			Close: func(entry *udpReplySocketEntry) error {
				if entry.cleanup != nil {
					entry.cleanup()
				}
				return entry.conn.Close()
			},
		})
	})
}

func (p *udpReplySocketPool) get(
	source netip.AddrPort,
	create func(netip.AddrPort) (*net.UDPConn, func(), error),
) (*udpReplySocketEntry, func(), error) {
	p.initialize()
	lease, err := p.pool.Acquire(source, func(source netip.AddrPort) (*udpReplySocketEntry, error) {
		socket, cleanup, createErr := create(source)
		if createErr != nil {
			return nil, createErr
		}
		return &udpReplySocketEntry{
			conn:    socket,
			writer:  bufio.NewPacketBatchWriter(bufio.NewPacketConn(socket)),
			cleanup: cleanup,
		}, nil
	})
	if errors.Is(err, ebpfRuntime.ErrDeadlinePoolClosed) {
		return nil, nil, net.ErrClosed
	}
	if err != nil {
		return nil, nil, err
	}
	return lease.Value(), lease.Release, nil
}

func (p *udpReplySocketPool) snapshot() udpReplySocketPoolSnapshot {
	p.initialize()
	snapshot := p.pool.Snapshot()
	return udpReplySocketPoolSnapshot{
		Count:            snapshot.Count,
		Peak:             snapshot.Peak,
		Evicted:          snapshot.Evicted,
		CapacityRejected: snapshot.CapacityRejected,
	}
}

func (p *udpReplySocketPool) socketCapacity() int64 {
	if p.capacity > 0 {
		return p.capacity
	}
	return udpReplySocketCapacity
}

func (p *udpReplySocketPool) startSweeper(ctx context.Context) {
	p.initialize()
	p.pool.Start(ctx)
}

func (p *udpReplySocketPool) stopSweeper() {
	p.initialize()
	p.pool.Stop()
}

func (p *udpReplySocketPool) reset() error {
	p.initialize()
	return p.pool.Reset()
}

func (p *udpReplySocketPool) close() error {
	p.initialize()
	return p.pool.Close()
}
