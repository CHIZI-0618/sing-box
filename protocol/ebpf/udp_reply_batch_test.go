//go:build with_ebpf && (linux || android)

package ebpf

import (
	"errors"
	"net"
	"net/netip"
	"strconv"
	"testing"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type discardReplyBatch struct{}

func (discardReplyBatch) WritePacketBatch(buffers []*buf.Buffer, _ []M.Socksaddr) error {
	buf.ReleaseMulti(buffers)
	return nil
}

func (discardReplyBatch) WriteOOBPacketBatch(buffers []*buf.Buffer, _ [][]byte, _ []M.Socksaddr) error {
	buf.ReleaseMulti(buffers)
	return nil
}

func BenchmarkCgroupReplyBatch(b *testing.B) {
	inbound := new(Inbound)
	inbound.listeners.udp4 = new(listener.Listener)
	inbound.listeners.udp4Batch = discardReplyBatch{}
	key := udpSessionKey{Source: netip.MustParseAddrPort("192.0.2.1:1234"), Scope: udpSessionScopeLocalCgroup}
	dst := netip.MustParseAddrPort("192.0.2.2:443")
	inbound.udpClientTable.setCgroupBinding(key, commonEBPF.OriginalDestination{Destination: dst}, netip.MustParseAddr("127.128.0.1"))
	state, _ := inbound.udpClientTable.load(key)
	writer := cgroupPacketWriter{inbound: inbound, key: key, clientState: state}
	for _, size := range []int{1, 16, 64} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			buffers := make([]*buf.Buffer, size)
			destinations := make([]M.Socksaddr, size)
			for j := range buffers {
				buffers[j] = buf.As([]byte("payload"))
				destinations[j] = M.SocksaddrFromNetIP(dst)
			}
			b.ReportAllocs()
			for b.Loop() {
				if err := writer.WritePacketBatch(buffers, destinations); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

type recordReplyBatch struct {
	discardReplyBatch
	sizes []int
	err   error
}

func (w *recordReplyBatch) WriteOOBPacketBatch(buffers []*buf.Buffer, infos [][]byte, destinations []M.Socksaddr) error {
	defer buf.ReleaseMulti(buffers)
	if len(buffers) != len(infos) || len(infos) != len(destinations) {
		panic("mismatched batch metadata")
	}
	w.sizes = append(w.sizes, len(buffers))
	return w.err
}

func TestRedirectReplyBatchKeepsFatalAndRejectedPackets(t *testing.T) {
	dst := netip.MustParseAddrPort("192.0.2.2:443")
	redirect := netip.MustParseAddr("127.128.0.1")
	original := commonEBPF.OriginalDestination{Destination: dst}
	valid := M.SocksaddrFromNetIP(dst)
	missing := M.SocksaddrFromNetIP(netip.MustParseAddrPort("192.0.2.3:443"))
	for _, shared := range []bool{false, true} {
		key := udpSessionKey{Source: netip.MustParseAddrPort("192.0.2.1:1234")}
		sink := &recordReplyBatch{err: net.ErrClosed}
		var writer N.PacketBatchWriter
		if shared {
			key.Scope = udpSessionScopeSharedRewrite
			s := new(sharedRewrite)
			s.listeners.udp4 = new(listener.Listener)
			s.listeners.udp4Batch = sink
			s.sharedUDPClientTable.setSharedBinding(key, original, redirect, nil)
			state, _ := s.sharedUDPClientTable.load(key)
			writer = &sharedPacketWriter{sharedRewrite: s, key: key, clientState: state}
		} else {
			key.Scope = udpSessionScopeLocalCgroup
			i := new(Inbound)
			i.listeners.udp4 = new(listener.Listener)
			i.listeners.udp4Batch = sink
			i.udpClientTable.setCgroupBinding(key, original, redirect)
			state, _ := i.udpClientTable.load(key)
			writer = &cgroupPacketWriter{inbound: i, key: key, clientState: state}
		}
		for _, destinations := range [][]M.Socksaddr{{missing, valid, missing, valid}, {missing, missing}} {
			buffers := make([]*buf.Buffer, len(destinations))
			for j := range buffers {
				buffers[j] = buf.NewPacket()
				_ = buffers[j].WriteByte(1)
			}
			var drops udpWriteDrops
			fatal := collectUDPWriteDrops(writer.WritePacketBatch(buffers, destinations), &drops)
			if drops.rejected != 2 || errors.Is(fatal, net.ErrClosed) != (len(destinations) == 4) || (len(destinations) == 2 && fatal != nil) {
				t.Fatalf("shared=%v rejected=%d fatal=%v", shared, drops.rejected, fatal)
			}
			for _, buffer := range buffers {
				if buffer.Len() != 0 {
					t.Fatal("buffer not released")
				}
			}
		}
		if len(sink.sizes) != 1 || sink.sizes[0] != 2 {
			t.Fatalf("shared=%v wrong batches: %v", shared, sink.sizes)
		}
	}
}

// Exercise binding checks, grouping and pool hits without socket I/O.
func BenchmarkTCReplyBatch(b *testing.B) {
	for _, tc := range []struct{ size, sources int }{{1, 1}, {16, 1}, {64, 1}, {16, 2}, {64, 8}} {
		b.Run(strconv.Itoa(tc.size)+"/sources="+strconv.Itoa(tc.sources), func(b *testing.B) {
			inbound := new(Inbound)
			defer inbound.udpReplySockets.close()
			key := udpSessionKey{Source: netip.MustParseAddrPort("192.0.2.1:1234"), Scope: udpSessionScopeLocalTC}
			buffers := make([]*buf.Buffer, tc.size)
			destinations := make([]M.Socksaddr, tc.size)
			for j := range buffers {
				dst := netip.AddrPortFrom(netip.MustParseAddr("192.0.2.2"), uint16(10000+j%tc.sources))
				if j < tc.sources {
					inbound.udpClientTable.setDirectBinding(key, dst, nil, 0)
					err := inbound.udpReplySockets.use(dst, newLoopbackUDPSocket, func(entry *udpReplySocketEntry) {
						entry.writer = discardReplyBatch{}
					})
					if err != nil {
						b.Fatal(err)
					}
				}
				buffers[j] = buf.As([]byte("payload"))
				destinations[j] = M.SocksaddrFromNetIP(dst)
			}
			state, _ := inbound.udpClientTable.load(key)
			writer := tcPacketWriter{inbound: inbound, key: key, clientState: state, newReplySocket: newLoopbackUDPSocket}
			b.ReportAllocs()
			for b.Loop() {
				if err := writer.WritePacketBatch(buffers, destinations); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
