//go:build with_ebpf && (linux || android)

package ebpf

import (
	"errors"
	"fmt"
	"net"

	"github.com/sagernet/sing-box/common/udpio"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func (c *udpNATConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	if c.isClosed() {
		buffer.Release()
		return net.ErrClosed
	}
	return c.writeResult(c.writer.WritePacket(buffer, destination), 1, false)
}

func (c *udpNATConn) CreatePacketBatchWriter() (N.PacketBatchWriter, bool) {
	if writer, loaded := bufio.CreatePacketBatchWriter(c.writer); loaded {
		return &udpNATBatchWriter{conn: c, writer: writer}, true
	}
	return nil, false
}

type udpNATBatchWriter struct {
	conn   *udpNATConn
	writer N.PacketBatchWriter
}

func (w *udpNATBatchWriter) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	if w.conn.isClosed() {
		buf.ReleaseMulti(buffers)
		return net.ErrClosed
	}
	return w.conn.writeResult(w.writer.WritePacketBatch(buffers, destinations), len(buffers), true)
}

func (c *udpNATConn) writeResult(err error, packets int, batch bool) error {
	c.service.writeCalls.Add(1)
	c.service.writePackets.Add(uint64(packets))
	if batch {
		c.service.writeBatches.Add(1)
	}
	var drops udpWriteDrops
	fatal := collectUDPWriteDrops(err, &drops)
	if drops.Busy > 0 {
		c.service.sendBusyDrops.Add(uint64(drops.Busy))
	}
	if drops.TooLarge > 0 {
		c.service.sendTooLargeDrops.Add(uint64(drops.TooLarge))
	}
	if drops.rejected > 0 {
		c.service.replyRejectedDrops.Add(uint64(drops.rejected))
	}
	if fatal == nil && packets > drops.Busy+drops.TooLarge+drops.rejected {
		c.refresh()
	}
	return fatal
}

// Only explicit reports from the send path are recoverable. In particular,
// errors.Is(err, EMSGSIZE) on a joined error could also hide a fatal sibling.
type udpWriteDrops struct {
	udpio.DatagramWriteDrops
	rejected int
}

type udpReplyRejected struct {
	packets int
	cause   error
}

func (e *udpReplyRejected) Error() string {
	return fmt.Sprint("UDP replies rejected: ", e.packets, ": ", e.cause)
}
func (e *udpReplyRejected) Unwrap() error { return e.cause }
func (e *udpReplyRejected) reject(err error) {
	e.packets++
	if e.cause == nil {
		e.cause = err
	}
}
func (e *udpReplyRejected) err() error {
	if e.packets == 0 {
		return nil
	}
	return &udpReplyRejected{packets: e.packets, cause: e.cause}
}
func rejectUDPReplies(rejected *udpReplyRejected, buffers []*buf.Buffer, err error) {
	buf.ReleaseMulti(buffers)
	rejected.packets += len(buffers)
	if rejected.cause == nil {
		rejected.cause = err
	}
}

func collectUDPWriteDrops(err error, drops *udpWriteDrops) error {
	switch err := err.(type) {
	case nil:
		return nil
	case *udpio.DatagramWriteDrops:
		drops.Busy += err.Busy
		drops.TooLarge += err.TooLarge
		return nil
	case *udpReplyRejected:
		drops.rejected += err.packets
		return nil
	case interface{ Unwrap() []error }:
		var fatal error
		for _, inner := range err.Unwrap() {
			fatal = errors.Join(fatal, collectUDPWriteDrops(inner, drops))
		}
		return fatal
	default:
		return err
	}
}
