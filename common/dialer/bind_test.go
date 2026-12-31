package dialer

import (
	"net/netip"
	"syscall"
	"testing"
)

func TestBindKeepsBaseControlOnRepeatedBind(t *testing.T) {
	for _, local := range []string{"127.0.0.1", "::1"} {
		t.Run(local, func(t *testing.T) {
			calls := 0
			d := &DefaultDialer{bindInterface: "lo", baseControl: func(string, string, syscall.RawConn) error { calls++; return nil }}
			d.dialer.Control = d.baseControl
			for attempt := 1; attempt <= 3; attempt++ {
				d = d.Bind("lo", 1, netip.MustParseAddr(local)).(*DefaultDialer)
				if d.dialer.Control == nil {
					t.Fatalf("lost control on bind %d", attempt)
				}
				if err := d.dialer.Control("tcp", "", nil); err != nil {
					t.Fatal(err)
				}
				if calls != attempt {
					t.Fatalf("bind %d: base control ran %d times", attempt, calls)
				}
			}
		})
	}
}
