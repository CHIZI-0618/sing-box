//go:build with_ebpf && (linux || android)

package ebpf

import (
	"context"
	"runtime"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/pipe"
)

// Use a distinct flow per worker so profiles separate cache contention
// from producer/consumer contention on a single session.
func BenchmarkUDPNATDuplex(b *testing.B) {
	for _, duplex := range []bool{false, true} {
		name := "uplink"
		if duplex {
			name = "duplex"
		}
		b.Run(name, func(b *testing.B) {
			n := runtime.GOMAXPROCS(0)
			handler := &udpNATTestHandler{connections: make(chan udpNATTestConnection, n)}
			service := newUDPNATService(handler, func(_ udpSessionKey, _, _ M.Socksaddr, _ any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
				return true, context.Background(), udpNATTestWriter{}, nil
			}, time.Minute)
			b.Cleanup(func() { service.Close() })
			dst := M.ParseSocksaddr("203.0.113.1:443")
			keys := make([]udpSessionKey, n)
			for j := range keys {
				src := M.ParseSocksaddr("192.0.2.1:53000")
				src.Port += uint16(j)
				keys[j] = udpSessionKey{Scope: udpSessionScopeLocalTC, Source: src.AddrPort(), SocketCookie: uint64(j + 1)}
				if _, ok := service.connection(keys[j], src, dst, nil); !ok {
					b.Fatal("prepare session")
				}
				<-handler.connections
			}
			var id atomic.Uint32
			b.ReportAllocs()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				key := keys[id.Add(1)-1]
				src := M.SocksaddrFromNetIP(key.Source)
				for pb.Next() {
					conn, ok := service.connection(key, src, dst, nil)
					if !ok {
						b.Error("missing session")
						return
					}
					conn.newPacketBufferBatch([]*buf.Buffer{buf.As([]byte("u"))}, []M.Socksaddr{dst})
					packet, _, err := conn.WaitReadPacket()
					if err != nil {
						b.Error(err)
						return
					}
					packet.Release()
					if duplex {
						if err = conn.WritePacket(buf.As([]byte("d")), dst); err != nil {
							b.Error(err)
							return
						}
					}
				}
			})
		})
	}
}

// Exercise session publication and retirement separately from steady-state
// forwarding. Periodic purge models a network generation change.
func BenchmarkUDPNATChurn(b *testing.B) {
	handler := &udpNATTestHandler{connections: make(chan udpNATTestConnection, 1)}
	var retired atomic.Int64
	s := newUDPNATService(handler, func(_ udpSessionKey, _, _ M.Socksaddr, _ any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
		return true, context.Background(), udpNATTestWriter{}, func(error) { retired.Add(1) }
	}, time.Minute)
	defer s.Close()
	src := M.ParseSocksaddr("192.0.2.1:53000")
	dst := M.ParseSocksaddr("203.0.113.1:443")
	key := udpSessionKey{Scope: udpSessionScopeLocalTC, Source: src.AddrPort()}
	b.ReportAllocs()
	for b.Loop() {
		key.SocketCookie++
		conn, ok := s.connection(key, src, dst, nil)
		if !ok || (<-handler.connections).conn != conn {
			b.Fatal("session not published")
		}
		if key.SocketCookie%128 == 0 {
			s.Purge()
		} else if err := conn.Close(); err != nil {
			b.Fatal(err)
		}
	}
	s.Purge()
	if retired.Load() != int64(b.N) || s.cache.Len() != 0 {
		b.Fatalf("retired %d of %d sessions, %d left", retired.Load(), b.N, s.cache.Len())
	}
}

// Isolate heap scheduling from timer wakeups and cache operations.
func BenchmarkUDPNATCleanupQueue(b *testing.B) {
	s := newIdleUDPNATService(nil, nil, time.Minute)
	defer s.Close()
	var entries [1024]udpNATCleanupEntry
	deadline := time.Now()
	for i := range entries {
		entries[i] = udpNATCleanupEntry{index: -1, conn: &udpNATConn{doneChan: make(chan struct{})}}
		s.cleanup.addOrUpdate(&entries[i], deadline)
	}
	b.ReportAllocs()
	for b.Loop() {
		entry := s.cleanup.popDue(deadline)
		if entry == nil {
			b.Fatal("empty heap")
		}
		deadline = deadline.Add(time.Microsecond)
		s.cleanup.addOrUpdate(entry, deadline)
	}
}

// Keep the backing buffers out of the measurement. The result slices
// belong to the caller, including for a one-datagram read.
func BenchmarkUDPNATBatchRead(b *testing.B) {
	for _, size := range []int{1, 8, 64} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			conn := &udpNATConn{service: new(udpNATService), readDeadline: pipe.MakeDeadline(), packetSignal: make(chan struct{}, 1)}
			conn.InitializeReadWaiter(N.ReadWaitOptions{BatchSize: 64})
			buffers := make([]*buf.Buffer, size)
			destinations := make([]M.Socksaddr, size)
			for j := range buffers {
				buffers[j] = buf.As([]byte("data"))
				destinations[j] = M.ParseSocksaddr("203.0.113.1:443")
			}
			b.ReportAllocs()
			for b.Loop() {
				conn.newPacketBufferBatch(buffers, destinations)
				read, _, err := conn.WaitReadPackets()
				if err != nil || len(read) != size {
					b.Fatalf("read %d/%d packets: %v", len(read), size, err)
				}
				buf.ReleaseMulti(read)
			}
		})
	}
}
