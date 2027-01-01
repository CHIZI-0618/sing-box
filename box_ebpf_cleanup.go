//go:build with_ebpf && (linux || android)

package box

import (
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/internal/ebpfcleanup"
	"github.com/sagernet/sing-box/internal/ebpfsocket"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	ebpfCloseRetryAttempts = 3
	ebpfCloseRetryDelay    = 25 * time.Millisecond
)

func retryRetainedEBPFResources() error {
	if err := ebpfcleanup.Retry(); err != nil {
		return E.Cause(err, "clean up resources retained by a previous eBPF inbound")
	}
	return nil
}

func retryRetainedEBPFResourcesOnClose() error {
	var err error
	for attempt := 0; attempt < ebpfCloseRetryAttempts; attempt++ {
		err = retryRetainedEBPFResources()
		if err == nil {
			return nil
		}
		if attempt+1 < ebpfCloseRetryAttempts {
			time.Sleep(ebpfCloseRetryDelay)
		}
	}
	return err
}

func prepareEBPFSockets(manager adapter.NetworkManager, inbounds []option.Inbound) error {
	return ebpfsocket.Prepare(manager, inbounds)
}

// The constructor owns rollback until its result is ready. The first scope
// cleanup runs last, after every inbound has had a chance to detach.
func finishEBPFSetup(manager adapter.NetworkManager, instance *Box, err error) error {
	if instance == nil {
		if closeErr := ebpfsocket.CloseUnclaimed(manager); closeErr != nil {
			return E.Errors(err, E.Cause(closeErr, "rollback eBPF self-bypass"))
		}
		return err
	}
	instance.scope.Add(func() error {
		return E.Errors(ebpfsocket.CloseUnclaimed(manager), retryRetainedEBPFResourcesOnClose())
	})
	return err
}
