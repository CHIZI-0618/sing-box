//go:build with_ebpf && (linux || android)

package ebpf

import (
	"net/netip"
	"sync"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

const udpBatchScratchRetainLimit = 256

// Each pooled group owns its buffers until the listener consumes them.
type udpListenerBatchGroup struct {
	buffers      []*buf.Buffer
	packetInfos  [][]byte
	destinations []M.Socksaddr
}

type udpListenerBatchScratch struct {
	ipv4 udpListenerBatchGroup
	ipv6 udpListenerBatchGroup
}

var udpListenerBatchPool = sync.Pool{
	New: func() any { return new(udpListenerBatchScratch) },
}

func acquireUDPListenerBatch() *udpListenerBatchScratch {
	return udpListenerBatchPool.Get().(*udpListenerBatchScratch)
}

func (s *udpListenerBatchScratch) add(buffer *buf.Buffer, packetInfo []byte, client M.Socksaddr, source netip.Addr) {
	group := &s.ipv4
	if source.Is6() {
		group = &s.ipv6
	}
	group.buffers = append(group.buffers, buffer)
	group.packetInfos = append(group.packetInfos, packetInfo)
	group.destinations = append(group.destinations, client)
}

func resetUDPBatchSlice[T any](items []T) []T {
	if cap(items) > udpBatchScratchRetainLimit {
		return nil
	}
	clear(items)
	return items[:0]
}

func releaseUDPListenerBatch(scratch *udpListenerBatchScratch) {
	if scratch == nil {
		return
	}
	for _, group := range []*udpListenerBatchGroup{&scratch.ipv4, &scratch.ipv6} {
		group.buffers = resetUDPBatchSlice(group.buffers)
		group.destinations = resetUDPBatchSlice(group.destinations)
		group.packetInfos = resetUDPBatchSlice(group.packetInfos)
	}
	udpListenerBatchPool.Put(scratch)
}

type udpPacketGroup struct {
	source       netip.AddrPort
	buffers      []*buf.Buffer
	destinations []M.Socksaddr
}

type udpPacketGroupScratch struct {
	indices map[netip.AddrPort]int
	groups  []udpPacketGroup
}

var udpPacketGroupPool = sync.Pool{
	New: func() any {
		return &udpPacketGroupScratch{indices: make(map[netip.AddrPort]int)}
	},
}

func acquireUDPPacketGroups() *udpPacketGroupScratch {
	return udpPacketGroupPool.Get().(*udpPacketGroupScratch)
}

func (s *udpPacketGroupScratch) group(source netip.AddrPort) *udpPacketGroup {
	// A single reply source needs no map. Keep only the additional
	// sources in the index, in order of first appearance.
	index := len(s.groups)
	if index != 0 && s.groups[0].source == source {
		return &s.groups[0]
	}
	if index > 1 {
		if existing, loaded := s.indices[source]; loaded {
			return &s.groups[existing]
		}
	}
	if index < cap(s.groups) {
		s.groups = s.groups[:index+1]
	} else {
		s.groups = append(s.groups, udpPacketGroup{})
	}
	group := &s.groups[index]
	group.source = source
	if index != 0 {
		s.indices[source] = index
	}
	return group
}

func releaseUDPPacketGroups(scratch *udpPacketGroupScratch) {
	if scratch == nil {
		return
	}
	if len(scratch.indices) > udpBatchScratchRetainLimit {
		scratch.indices = make(map[netip.AddrPort]int)
	} else {
		clear(scratch.indices)
	}
	for index := range scratch.groups {
		group := &scratch.groups[index]
		group.source = netip.AddrPort{}
		group.buffers = resetUDPBatchSlice(group.buffers)
		group.destinations = resetUDPBatchSlice(group.destinations)

	}
	if cap(scratch.groups) > udpBatchScratchRetainLimit {
		scratch.groups = nil
	} else {
		scratch.groups = scratch.groups[:0]
	}
	udpPacketGroupPool.Put(scratch)
}
