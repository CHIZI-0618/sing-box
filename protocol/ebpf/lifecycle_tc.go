//go:build with_ebpf && (linux || android)

package ebpf

import (
	"net/netip"
	"sync"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	E "github.com/sagernet/sing/common/exceptions"
)

type tcOwner struct {
	tcDataPlane                tcRuntime
	tcDataPlaneAccess          sync.RWMutex
	pendingTCNetworkGeneration uint32
}

func (i *tcOwner) tcBackend() *commonEBPF.TCBackend {
	i.tcDataPlaneAccess.RLock()
	defer i.tcDataPlaneAccess.RUnlock()
	if i.tcDataPlane == nil {
		return nil
	}
	return i.tcDataPlane.Backend()
}

func (i *tcOwner) setTCDataPlane(dataPlane tcRuntime) {
	i.tcDataPlaneAccess.Lock()
	i.tcDataPlane = dataPlane
	i.pendingTCNetworkGeneration = 0
	i.tcDataPlaneAccess.Unlock()
}

func (i *tcOwner) takeTCDataPlane() tcRuntime {
	i.tcDataPlaneAccess.Lock()
	dataPlane := i.tcDataPlane
	i.tcDataPlane = nil
	i.pendingTCNetworkGeneration = 0
	i.tcDataPlaneAccess.Unlock()
	return dataPlane
}

func (i *tcOwner) tcDataPlaneInstance() tcRuntime {
	i.tcDataPlaneAccess.RLock()
	defer i.tcDataPlaneAccess.RUnlock()
	return i.tcDataPlane
}

func (i *tcOwner) pendingTCNetworkGenerationValue() uint32 {
	i.tcDataPlaneAccess.RLock()
	defer i.tcDataPlaneAccess.RUnlock()
	return i.pendingTCNetworkGeneration
}

func (i *tcOwner) reconcileTCDataPlane(localInterface string, sharedInterfaces []string, hostAddresses []netip.Addr) error {
	i.tcDataPlaneAccess.RLock()
	defer i.tcDataPlaneAccess.RUnlock()
	if i.tcDataPlane == nil {
		return nil
	}
	return i.tcDataPlane.Reconcile(localInterface, sharedInterfaces, hostAddresses)
}

// Keep the owner reachable after both normal shutdown and startup cleanup.
func (i *tcOwner) closeTakenTCDataPlane(dataPlane tcRuntime) error {
	if dataPlane == nil {
		return nil
	}
	err := dataPlane.Close()
	if !dataPlane.IsClosed() {
		i.setTCDataPlane(dataPlane)
		if err == nil {
			err = E.New("TC eBPF data plane remained open after close")
		}
	}
	return err
}

func (i *tcOwner) closeTCDataPlane() error {
	return i.closeTakenTCDataPlane(i.takeTCDataPlane())
}
