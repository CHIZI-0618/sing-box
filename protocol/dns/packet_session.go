package dns

import (
	"context"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/canceler"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/task"
)

// A native idle timer can replace the DNS timer only if a blocked read also
// observes context cancellation and returns an owned datagram on success.
type contextPacketReader interface {
	canceler.PacketConn
	ReadPacketContext(ctx context.Context, deadline time.Time) (*buf.Buffer, M.Socksaddr, error)
}

// packetSession owns one reader. Asynchronous writers may call Update
// concurrently with WaitReadPacket.
type packetSession struct {
	ctx     context.Context
	reader  contextPacketReader
	waiter  N.PacketReadWaiter
	timeout *canceler.Instance
}

// runPacketSession closes conn when the loop ends. Only use a connection's
// own idle timer when the same connection can also interrupt a blocked read.
// Never unwrap a connection to discover these capabilities: a wrapper can
// impose its own read, accounting or cancellation semantics.
func runPacketSession(ctx context.Context, conn N.PacketConn, waiter N.PacketReadWaiter, idle time.Duration, run func(*packetSession, context.CancelCauseFunc) error) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	session := &packetSession{ctx: ctx, waiter: waiter}
	if reader, ok := conn.(contextPacketReader); ok {
		if current := reader.Timeout(); (current > 0 && current <= idle) || reader.SetTimeout(idle) {
			session.reader = reader
			defer conn.Close()
			return run(session, cancel)
		}
	}
	session.timeout = canceler.New(ctx, cancel, idle)
	var group task.Group
	group.Append0(func(context.Context) error { return run(session, cancel) })
	group.Cleanup(func() { conn.Close() })
	return group.Run(ctx)
}

func (s *packetSession) WaitReadPacket() (*buf.Buffer, M.Socksaddr, error) {
	if s.reader != nil {
		return s.reader.ReadPacketContext(s.ctx, time.Time{})
	}
	return s.waiter.WaitReadPacket()
}

// Update marks activity for connections without a native idle timer.
func (s *packetSession) Update() {
	if s.timeout != nil {
		s.timeout.Update()
	}
}
