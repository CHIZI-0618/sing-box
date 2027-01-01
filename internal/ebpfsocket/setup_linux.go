//go:build with_ebpf && (linux || android)

package ebpfsocket

import (
	"runtime"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
)

// CloseUnclaimed releases a prepared self-bypass that no eBPF
// inbound claimed during initialization. The box registers it at construction,
// so it runs last when the box closes.
func CloseUnclaimed(networkManager adapter.NetworkManager) error {
	closer, loaded := networkManager.(interface {
		CloseUnclaimedEBPFSelfBypass() error
	})
	if !loaded {
		return nil
	}
	return closer.CloseUnclaimedEBPFSelfBypass()
}

func Prepare(networkManager adapter.NetworkManager, inbounds []option.Inbound) error {
	localInstances := 0
	localSocketAssign := false
	for _, inbound := range inbounds {
		switch inbound.Type {
		case C.TypeEBPF:
			ebpfOptions, loaded := inbound.Options.(*option.EBPFInboundOptions)
			if !loaded {
				return E.New("invalid eBPF inbound options")
			}
			localEnabled, _ := ebpfOptions.EffectiveEnablement()
			if localEnabled {
				localInstances++
				localSocketAssign = ebpfOptions.Local.DataPlane == "socket_assign"
			}
		}
	}
	if localInstances > 1 {
		return E.New("only one local or hybrid eBPF inbound is supported")
	}
	if localInstances == 0 {
		return nil
	}
	var tracker *commonEBPF.SelfBypass
	var err error
	if runtime.GOOS == "android" {
		tracker, err = commonEBPF.NewSelfBypassWithCapacity(commonEBPF.CompactSelfBypassSocketCapacity)
	} else {
		tracker, err = commonEBPF.NewSelfBypass()
	}
	if err != nil {
		return err
	}
	setter, loaded := networkManager.(interface {
		SetEBPFSelfBypass(*commonEBPF.SelfBypass) error
	})
	if !loaded {
		_ = tracker.Close()
		return E.New("network manager does not support eBPF self-bypass sockets")
	}
	if err = setter.SetEBPFSelfBypass(tracker); err != nil {
		_ = tracker.Close()
		return err
	}
	if setter, loaded := networkManager.(interface{ SetEBPFLocalSocketAssign(bool) }); loaded {
		setter.SetEBPFLocalSocketAssign(localSocketAssign)
	}
	return nil
}
