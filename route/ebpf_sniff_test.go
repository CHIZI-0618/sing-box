//go:build with_ebpf && (linux || android)

package route

import (
	"context"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type queuedSniffConn struct {
	adapter.EBPFPacketReader
	packet      *buf.Buffer
	destination M.Socksaddr
}

func (c *queuedSniffConn) ReadPacketContext(_ context.Context, deadline time.Time) (*buf.Buffer, M.Socksaddr, error) {
	if deadline.IsZero() || c.packet == nil {
		panic("unexpected sniff read")
	}
	packet := c.packet
	c.packet = nil
	return packet, c.destination, nil
}

func TestEBPFSniffRetainsDNSPacket(t *testing.T) {
	query, err := new(mDNS.Msg).SetQuestion("example.org.", mDNS.TypeA).Pack()
	require.NoError(t, err)
	packet := buf.As(query)
	dst := M.ParseSocksaddr("192.0.2.1:5353")
	conn := &queuedSniffConn{packet: packet, destination: dst}
	router := Router{logger: log.NewNOPFactory().Logger()}
	metadata := adapter.InboundContext{InboundType: C.TypeEBPF, Network: N.NetworkUDP, Destination: dst}
	_, cached, err := router.actionSniff(t.Context(), &metadata, &R.RuleActionSniff{}, nil, conn, nil, nil)
	defer N.ReleaseMultiPacketBuffer(cached)
	require.NoError(t, err)
	require.Equal(t, C.ProtocolDNS, metadata.Protocol)
	require.Len(t, cached, 1)
	require.Same(t, packet, cached[0].Buffer)
	require.Equal(t, dst, cached[0].Destination)
}
