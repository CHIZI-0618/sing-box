package dialer

import (
	"io"
	"testing"

	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func TestUntrackedSlowOpenCloseBeforeWriteTo(t *testing.T) {
	d, err := NewDefault(t.Context(), option.DialerOptions{AbstractDialerOptions: option.AbstractDialerOptions{TCPFastOpen: true}})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := d.DialContext(t.Context(), N.NetworkTCP, M.ParseSocksaddr("127.0.0.1:12345"))
	if err != nil {
		t.Fatal(err)
	}
	if err = conn.Close(); err != nil {
		t.Fatal(err)
	}
	if n, err := conn.(io.WriterTo).WriteTo(io.Discard); n != 0 || err != nil {
		t.Fatalf("WriteTo after close: %d, %v", n, err)
	}
}
