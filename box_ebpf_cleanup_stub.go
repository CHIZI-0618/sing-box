//go:build !with_ebpf || (!linux && !android)

package box

import (
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
)

func retryRetainedEBPFResources() error {
	return nil
}

func prepareEBPFSockets(adapter.NetworkManager, []option.Inbound) error { return nil }
func finishEBPFSetup(_ adapter.NetworkManager, _ *Box, err error) error { return err }
