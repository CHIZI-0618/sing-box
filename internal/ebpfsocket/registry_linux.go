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
