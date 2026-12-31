//go:build !with_ebpf && linux

package listener

import (
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

type plainOOBHandler chan bool

func (h plainOOBHandler) NewPacket(b *buf.Buffer, _ []byte, _ M.Socksaddr) {
	h <- string(b.Bytes()) == "plain"
}
func (h plainOOBHandler) NewOOBPacketBatch(b []*buf.Buffer, _ [][]byte, _ []M.Socksaddr) {
	buf.ReleaseMulti(b)
	h <- false
}

func TestPlainOOBUsesSinglePacket(t *testing.T) {
	received := make(plainOOBHandler, 1)
	l := New(Options{Context: t.Context(), Logger: log.NewNOPFactory().Logger(), Network: []string{"udp"}, OOBPacketHandler: received, DisablePacketOutput: true})
	if err := l.Start(); err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.DialUDP("udp4", nil, l.UDPConn().LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err = c.Write([]byte("plain")); err != nil {
		t.Fatal(err)
	}
	select {
	case ok := <-received:
		if !ok {
			t.Fatal("unexpected datagram or batch")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no datagram")
	}
}
