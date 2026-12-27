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
	var reader adapter.EBPFPacketReader = conn
	dst := M.ParseSocksaddr("192.0.2.1:443")
	packet := buf.NewSize(128)
	conn.newPacketBuffer(packet, dst)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := reader.ReadPacketContext(ctx, time.Time{})
	require.ErrorIs(t, err, context.Canceled)
	_, _, err = reader.ReadPacketContext(t.Context(), time.Now().Add(-time.Second))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	got, destination, err := reader.ReadPacketContext(t.Context(), time.Now().Add(time.Second))
	require.NoError(t, err)
	require.Same(t, packet, got)
	require.Equal(t, dst, destination)
	require.Zero(t, conn.service.queuedBytes.Load())
	got.Release()
	_, _, err = reader.ReadPacketContext(t.Context(), time.Now().Add(time.Millisecond))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.NoError(t, conn.Close())
	_, _, err = reader.ReadPacketContext(t.Context(), time.Time{})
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

func TestPacketDNSDestinations(t *testing.T) {
	for _, idle := range []time.Duration{time.Minute, 5 * time.Second} {
		t.Run(idle.String(), func(t *testing.T) {
			replies := make(chan M.Socksaddr, 2)
			conn := newPacketTestService(t, packetDNSWriter{replies: replies}, idle)()
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			query := packetDNSQuery(t)
			first, second := M.ParseSocksaddr("192.0.2.1:53"), M.ParseSocksaddr("[2001:db8::2]:53")
			cached := N.NewPacketBuffer()
			cached.Buffer, cached.Destination = buf.As(query), first
			conn.newPacketBuffer(buf.As(query), second)
			done := make(chan error, 1)
			go func() {
				done <- dnsOutbound.NewDNSPacketConnection(ctx, packetDNSRouter{}, conn, []*N.PacketBuffer{cached}, adapter.InboundContext{InboundType: C.TypeEBPF})
			}()
			for _, dst := range []M.Socksaddr{first, second} {
				select {
				case reply := <-replies:
					require.Equal(t, dst, reply)
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
			require.Equal(t, min(idle, C.DNSTimeout), conn.Timeout())
			cancel()
			select {
			case err := <-done:
				require.ErrorIs(t, err, context.Canceled)
			case <-time.After(time.Second):
				t.Fatal("DNS read did not stop")
			}
			require.True(t, conn.isClosed())
		})
	}
}

func TestPacketDNSWriteFailure(t *testing.T) {
	failure := errors.New("reply failed")
	conn := newPacketTestService(t, packetDNSWriter{err: failure}, time.Minute)()
	conn.newPacketBuffer(buf.As(packetDNSQuery(t)), M.ParseSocksaddr("192.0.2.1:53"))
	err := dnsOutbound.NewDNSPacketConnection(t.Context(), packetDNSRouter{}, conn, nil, adapter.InboundContext{InboundType: C.TypeEBPF})
	require.ErrorIs(t, err, failure)
	require.True(t, conn.isClosed())
}

func BenchmarkUDPFirstPacketDNS(b *testing.B) {
	for _, direct := range []bool{false, true} {
		name := "copy"
		if direct {
			name = "queue"
		}
		b.Run(name, func(b *testing.B) {
			conn := newPacketTestService(b, udpNATTestWriter{}, time.Minute)()
			query := packetDNSQuery(b)
			dst := M.ParseSocksaddr("192.0.2.1:53")
			b.ReportAllocs()
			for b.Loop() {
				conn.newPacketBuffer(buf.As(query), dst)
				deadline := time.Now().Add(time.Second)
				var buffer *buf.Buffer
				var err error
				if direct {
					buffer, _, err = conn.ReadPacketContext(b.Context(), deadline)
				} else {
					buffer = buf.NewPacket()
					done := make(chan struct{})
					go func() {
						conn.SetReadDeadline(deadline)
						_, err = conn.ReadPacket(buffer)
						conn.SetReadDeadline(time.Time{})
						close(done)
					}()
					<-done
				}
				if err != nil {
					b.Fatal(err)
				}
				if err = sniff.DomainNameQuery(b.Context(), &adapter.InboundContext{}, buffer.Bytes()); err != nil {
					b.Fatal(err)
				}
				buffer.Release()
			}
		})
	}
}

// Include session creation, one local reply and teardown. End both paths
// through the same writer error without waiting for an idle timeout.
func BenchmarkUDPDNSSession(b *testing.B) {
	for _, inbound := range []string{C.TypeTun, C.TypeEBPF} {
		name := "standard"
		if inbound == C.TypeEBPF {
			name = "queue"
		}
		b.Run(name, func(b *testing.B) {
			open := newPacketTestService(b, packetDNSWriter{err: io.ErrClosedPipe}, time.Minute)
			dst := M.ParseSocksaddr("192.0.2.1:53")
			query := packetDNSQuery(b)
			b.ReportAllocs()
			for b.Loop() {
				conn := open()
				conn.newPacketBuffer(buf.As(query), dst)
				_ = dnsOutbound.NewDNSPacketConnection(b.Context(), packetDNSRouter{}, conn, nil, adapter.InboundContext{InboundType: inbound})
			}
		})
	}
}
