package dialer

import (
	"context"
	"net"
	"syscall"

	"github.com/sagernet/sing/common/control"
)

// appendDialerControl adds fn to whichever hook the dialer uses. net.Dialer
// ignores Control once ControlContext is set by eBPF self-bypass.
func appendDialerControl(dialer *net.Dialer, fn control.Func) {
	if fn == nil {
		return
	}
	if dialer.ControlContext != nil {
		baseContext := dialer.ControlContext
		dialer.ControlContext = func(ctx context.Context, network, address string, rawConn syscall.RawConn) error {
			if err := fn(network, address, rawConn); err != nil {
				return err
			}
			return baseContext(ctx, network, address, rawConn)
		}
		return
	}
	dialer.Control = control.Append(dialer.Control, fn)
}
