//go:build with_ebpf && linux

package listener

import (
	"runtime"
	"sync"

	"github.com/sagernet/sing-box/common/udpio"
	"github.com/sagernet/sing/common/buf"
	sBufio "github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type udpBatchState struct {
	udpReadAccess  sync.RWMutex
	udpBatchReader udpio.OOBPacketBatchReadWaiter
}

type oobPacketBatchHandler interface {
	NewOOBPacketBatch(buffers []*buf.Buffer, oobs [][]byte, sources []M.Socksaddr)
}

func (l *Listener) tryOOBPacketBatch() bool {
	handler, ok := l.oobPacketHandler.(oobPacketBatchHandler)
	if !ok {
		return false
	}
	reader, ok := udpio.NewOOBPacketBatchReadWaiter(l.udpConn, 1024)
	if !ok {
		return false
	}
	reader.InitializeReadWaiter(N.ReadWaitOptions{BatchSize: sBufio.DefaultPacketReadBatchSize})
	l.udpReadAccess.Lock()
	l.udpBatchReader = reader
	l.udpReadAccess.Unlock()
	l.loopUDPInOOBBatch(handler, reader)
	return true
}

func (l *Listener) UDPReadDiagnostics() (udpio.OOBPacketBatchReadDiagnostics, bool) {
	l.udpReadAccess.RLock()
	reader := l.udpBatchReader
	l.udpReadAccess.RUnlock()
	if reader == nil {
		return udpio.OOBPacketBatchReadDiagnostics{}, false
	}
	return reader.Diagnostics(), true
}

func (l *Listener) loopUDPInOOBBatch(handler oobPacketBatchHandler, reader udpio.OOBPacketBatchReadWaiter) {
	batchSize := sBufio.DefaultPacketReadBatchSize
	for {
		fullBatchesBefore := reader.Diagnostics().FullBatches
		buffers, oobs, sources, err := reader.WaitReadOOBPackets()
		if err != nil {
			buf.ReleaseMulti(buffers)
			if l.shutdown.Load() && E.IsClosed(err) {
				return
			}
			l.releaseUDP()
			l.udpConn.Close()
			l.logger.Error("UDP listener closed: ", err)
			return
		}
		fullBatch := len(buffers) >= batchSize || reader.Diagnostics().FullBatches > fullBatchesBefore
		handler.NewOOBPacketBatch(buffers, oobs, sources)
		if fullBatch {
			runtime.Gosched()
		}
	}
}
