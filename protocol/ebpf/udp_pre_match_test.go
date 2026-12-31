//go:build with_ebpf && (linux || android)

package ebpf

import (
	"context"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/sniff"
	C "github.com/sagernet/sing-box/constant"
	dnsOutbound "github.com/sagernet/sing-box/protocol/dns"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func newPacketTestService(t testing.TB, writer N.PacketWriter, timeout time.Duration) func() *udpNATConn {
	connections := make(chan udpNATTestConnection, 1)
	service := newUDPNATService(&udpNATTestHandler{connections: connections},
		func(udpSessionKey, M.Socksaddr, M.Socksaddr, any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
			return true, context.Background(), writer, nil
		}, timeout)
	t.Cleanup(func() { service.Close() })
	return func() *udpNATConn {
		_, ok := service.connection(udpSessionKey{}, M.Socksaddr{}, M.Socksaddr{}, nil)
		if !ok {
			t.Fatal("failed to open NAT session")
		}
		return (<-connections).conn.(*udpNATConn)
	}
}

func TestPacketContextRead(t *testing.T) {
	conn := newPacketTestService(t, udpNATTestWriter{}, time.Minute)()
	dst := M.ParseSocksaddr("192.0.2.1:443")
	packet := buf.NewSize(128)
	conn.newPacketBuffer(packet, dst)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := conn.ReadPacketContext(ctx, time.Time{})
	require.ErrorIs(t, err, context.Canceled)
	_, _, err = conn.ReadPacketContext(t.Context(), time.Now().Add(-time.Second))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	got, destination, err := conn.ReadPacketContext(t.Context(), time.Now().Add(time.Second))
	require.NoError(t, err)
	require.Same(t, packet, got)
	require.Equal(t, dst, destination)
	require.Zero(t, conn.service.queuedBytes.Load())
	got.Release()
	_, _, err = conn.ReadPacketContext(t.Context(), time.Now().Add(time.Millisecond))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.NoError(t, conn.Close())
	_, _, err = conn.ReadPacketContext(t.Context(), time.Time{})
	require.ErrorIs(t, err, io.ErrClosedPipe)
}

type packetDNSRouter struct{ adapter.DNSRouter }

func (packetDNSRouter) ExchangeAsync(_ context.Context, query *mDNS.Msg, _ adapter.DNSQueryOptions, callback func(*mDNS.Msg, error)) {
	callback(new(mDNS.Msg).SetReply(query), nil)
}

type packetDNSWriter struct {
	replies chan M.Socksaddr
	err     error
}

func (w packetDNSWriter) WritePacket(buffer *buf.Buffer, dst M.Socksaddr) error {
	buffer.Release()
	if w.replies != nil {
		w.replies <- dst
	}
	return w.err
}

func packetDNSQuery(t testing.TB) []byte {
	query, err := new(mDNS.Msg).SetQuestion("example.org.", mDNS.TypeA).Pack()
	require.NoError(t, err)
	return query
}

type countedDNSConn struct {
	N.PacketConn
	bytes int64
}

func (c *countedDNSConn) UnwrapPacketReader() (N.PacketReader, []N.CountFunc) {
	return c.PacketConn, []N.CountFunc{func(n int64) { c.bytes += n }}
}

func TestPacketDNSDestinations(t *testing.T) {
	for _, tc := range []struct {
		name           string
		idle, wantIdle time.Duration
		wrapped        bool
	}{
		{"native", time.Minute, C.DNSTimeout, false},
		{"shorter", 5 * time.Second, 5 * time.Second, false},
		{"counted", time.Minute, time.Minute, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			replies := make(chan M.Socksaddr, 2)
			conn := newPacketTestService(t, packetDNSWriter{replies: replies}, tc.idle)()
			var input N.PacketConn = conn
			counter := &countedDNSConn{PacketConn: conn}
			if tc.wrapped {
				input = counter
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			query := packetDNSQuery(t)
			first, second := M.ParseSocksaddr("192.0.2.1:53"), M.ParseSocksaddr("[2001:db8::2]:53")
			cached := N.NewPacketBuffer()
			cached.Buffer, cached.Destination = buf.As(query), first
			done := make(chan error, 1)
			go func() {
				done <- dnsOutbound.NewDNSPacketConnection(ctx, packetDNSRouter{}, input, []*N.PacketBuffer{cached}, adapter.InboundContext{})
			}()
			for i, dst := range []M.Socksaddr{first, second} {
				if i == 1 {
					// Only enqueue after the cached reply. The second request
					// must exercise the session reader, including counters.
					conn.newPacketBuffer(buf.As(query), second)
				}
				select {
				case reply := <-replies:
					require.Equal(t, dst, reply)
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
			require.Equal(t, tc.wantIdle, conn.Timeout())
			if tc.wrapped {
				require.EqualValues(t, 2*len(query), counter.bytes)
			}
			cancel()
			select {
			case err := <-done:
				if tc.wrapped {
					require.True(t, errors.Is(err, context.Canceled) || errors.Is(err, io.ErrClosedPipe), "unexpected cancellation error: %v", err)
				} else {
					require.ErrorIs(t, err, context.Canceled)
				}
			case <-time.After(time.Second):
				t.Fatal("DNS read did not stop")
			}
			require.True(t, conn.isClosed())
		})
	}
}

func TestPacketDNSIdleClose(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	replies := make(chan M.Socksaddr, 1)
	conn := newPacketTestService(t, packetDNSWriter{replies: replies}, 250*time.Millisecond)()
	dst := M.ParseSocksaddr("192.0.2.1:53")
	conn.newPacketBuffer(buf.As(packetDNSQuery(t)), dst)
	err := dnsOutbound.NewDNSPacketConnection(ctx, packetDNSRouter{}, conn, nil, adapter.InboundContext{})
	require.NoError(t, ctx.Err())
	require.ErrorIs(t, err, io.ErrClosedPipe)
	require.True(t, conn.isClosed())
	require.Zero(t, conn.service.queuedBytes.Load())
	select {
	case reply := <-replies:
		require.Equal(t, dst, reply)
	default:
		t.Fatal("session expired without a reply")
	}
}

func TestPacketDNSMalformedCacheReleased(t *testing.T) {
	conn := newPacketTestService(t, udpNATTestWriter{}, time.Minute)()
	cached := []*N.PacketBuffer{N.NewPacketBuffer(), N.NewPacketBuffer()}
	first, pending := buf.NewSize(64), buf.NewSize(64)
	cached[0].Buffer, cached[1].Buffer = first, pending
	err := dnsOutbound.NewDNSPacketConnection(t.Context(), packetDNSRouter{}, conn, cached, adapter.InboundContext{})
	require.Error(t, err)
	require.True(t, conn.isClosed())
	require.Zero(t, first.Cap())
	require.Zero(t, pending.Cap())
}

func TestPacketDNSWriteFailure(t *testing.T) {
	failure := errors.New("reply failed")
	conn := newPacketTestService(t, packetDNSWriter{err: failure}, time.Minute)()
	conn.newPacketBuffer(buf.As(packetDNSQuery(t)), M.ParseSocksaddr("192.0.2.1:53"))
	err := dnsOutbound.NewDNSPacketConnection(t.Context(), packetDNSRouter{}, conn, nil, adapter.InboundContext{InboundType: C.TypeEBPF})
	require.ErrorIs(t, err, failure)
	require.True(t, conn.isClosed())
}

func TestPacketCacheExposesOnlyFirstDatagram(t *testing.T) {
	conn := newPacketTestService(t, udpNATTestWriter{}, time.Minute)()
	first, second := M.ParseSocksaddr("192.0.2.1:53"), M.ParseSocksaddr("[2001:db8::1]:443")
	require.Nil(t, conn.ReadCachedPacket())
	buffer := buf.NewSize(64)
	conn.newPacketBuffer(buffer, first)
	conn.newPacketBuffer(buf.As([]byte("second")), second)
	cached := conn.ReadCachedPacket()
	require.NotNil(t, cached)
	defer N.ReleaseMultiPacketBuffer([]*N.PacketBuffer{cached})
	require.Same(t, buffer, cached.Buffer)
	require.Equal(t, first, cached.Destination)
	require.Nil(t, conn.ReadCachedPacket())
	require.EqualValues(t, 1, conn.service.queueDepth.Load())
	packet, dst, err := conn.ReadPacketContext(t.Context(), time.Now().Add(time.Second))
	require.NoError(t, err)
	defer packet.Release()
	require.Equal(t, second, dst)
	require.Equal(t, "second", string(packet.Bytes()))
	require.Zero(t, conn.service.queuedBytes.Load())
}

func BenchmarkUDPFirstPacketDNS(b *testing.B) {
	for _, name := range []string{"copy", "cache"} {
		b.Run(name, func(b *testing.B) {
			conn := newPacketTestService(b, udpNATTestWriter{}, time.Minute)()
			query := packetDNSQuery(b)
			dst := M.ParseSocksaddr("192.0.2.1:53")
			b.ReportAllocs()
			for b.Loop() {
				// Reuse the empty queue to isolate first-read cost from session setup.
				conn.packetAccess.Lock()
				conn.firstRead = false
				conn.packetAccess.Unlock()
				conn.newPacketBuffer(buf.As(query), dst)
				var packet *N.PacketBuffer
				if name == "cache" {
					packet = conn.ReadCachedPacket()
				} else {
					packet = N.NewPacketBuffer()
					packet.Buffer = buf.NewPacket()
					var err error
					packet.Destination, err = conn.ReadPacket(packet.Buffer)
					if err != nil {
						b.Fatal(err)
					}
				}
				if err := sniff.DomainNameQuery(b.Context(), &adapter.InboundContext{}, packet.Buffer.Bytes()); err != nil {
					b.Fatal(err)
				}
				packet.Buffer.Release()
				N.PutPacketBuffer(packet)
			}
		})
	}
}

type benchmarkDNSWriter struct {
	left   int
	cancel context.CancelFunc
}

func (w *benchmarkDNSWriter) WritePacket(buffer *buf.Buffer, _ M.Socksaddr) error {
	buffer.Release()
	if w.cancel == nil {
		return io.ErrClosedPipe
	}
	w.left--
	if w.left == 0 {
		w.cancel()
	}
	return nil
}

// Decline the shorter DNS timeout without changing the read method set or
// allocating an extra multi-interface wrapper on the standard path.
type standardDNSConn struct{ *udpNATConn }

func (standardDNSConn) SetTimeout(time.Duration) bool { return false }

// Both paths include setup, synchronous replies and teardown.
func BenchmarkUDPDNSSession(b *testing.B) {
	for _, tc := range []struct {
		name    string
		packets int
		fail    bool
	}{
		{"write_error", 1, true},
		{"one", 1, false},
		{"sixteen", 16, false},
	} {
		for _, mode := range []string{"standard", "queue"} {
			b.Run(tc.name+"/"+mode, func(b *testing.B) {
				writer := &benchmarkDNSWriter{}
				open := newPacketTestService(b, writer, time.Minute)
				dst := M.ParseSocksaddr("192.0.2.1:53")
				query := packetDNSQuery(b)
				b.ReportAllocs()
				for b.Loop() {
					ctx := b.Context()
					if !tc.fail {
						ctx, writer.cancel = context.WithCancel(ctx)
						writer.left = tc.packets
					}
					conn := open()
					for range tc.packets {
						conn.newPacketBuffer(buf.As(query), dst)
					}
					var input N.PacketConn = conn
					if mode == "standard" {
						input = standardDNSConn{conn}
					}
					_ = dnsOutbound.NewDNSPacketConnection(ctx, packetDNSRouter{}, input, nil, adapter.InboundContext{})
					if writer.cancel != nil {
						writer.cancel()
					}
					if writer.left != 0 || !conn.isClosed() {
						b.Fatal("incomplete DNS session")
					}
				}
			})
		}
	}
}
