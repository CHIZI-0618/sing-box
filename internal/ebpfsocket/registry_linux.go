//go:build with_ebpf && (linux || android)

package ebpfsocket

import (
	"github.com/sagernet/sing-box/adapter"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
)

// RegistryFrom keeps optional socket ownership out of the NetworkManager contract.
func RegistryFrom(manager adapter.NetworkManager) commonEBPF.SocketRegistry {
	if provider, ok := manager.(interface {
		EBPFSelfBypassRegistry() commonEBPF.SocketRegistry
	}); ok {
		return provider.EBPFSelfBypassRegistry()
	}
	return nil
}

func LocalSocketAssign(networkManager adapter.NetworkManager) bool {
	provider, loaded := networkManager.(interface{ EBPFLocalSocketAssign() bool })
	return loaded && provider.EBPFLocalSocketAssign()
}

func TrackerFrom(manager adapter.NetworkManager) *commonEBPF.SelfBypass {
	if provider, ok := manager.(interface{ EBPFSelfBypass() *commonEBPF.SelfBypass }); ok {
		return provider.EBPFSelfBypass()
	}
	return nil
}

func Clear(manager adapter.NetworkManager, tracker *commonEBPF.SelfBypass) {
	if clearer, ok := manager.(interface{ ClearEBPFSelfBypass(*commonEBPF.SelfBypass) }); ok {
		clearer.ClearEBPFSelfBypass(tracker)
	}
}

// Claim preserves compatibility with managers without explicit ownership transfer.
func Claim(manager adapter.NetworkManager, tracker *commonEBPF.SelfBypass) bool {
	claimer, ok := manager.(interface {
		ClaimEBPFSelfBypass(*commonEBPF.SelfBypass) bool
	})
	return !ok || claimer.ClaimEBPFSelfBypass(tracker)
}
