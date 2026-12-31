//go:build !with_ebpf || !linux

package listener

type udpBatchState struct{}

func (*Listener) tryOOBPacketBatch() bool { return false }
