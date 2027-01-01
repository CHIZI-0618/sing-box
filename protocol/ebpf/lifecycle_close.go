//go:build with_ebpf && (linux || android)

package ebpf

import (
	"github.com/sagernet/sing-box/internal/ebpfsocket"
	E "github.com/sagernet/sing/common/exceptions"
)

func (i *Inbound) Close() error {
	// Record the inbound before releasing anything: a concurrent initialization
	// then waits for this Close instead of missing resources it retains.
	retainForRetry(i)
	i.lifecycleAccess.Lock()
	defer i.lifecycleAccess.Unlock()
	err := i.closeResources()
	if !i.retainsResources() {
		releaseRetained(i)
	}
	return err
}

func (i *Inbound) cleanupStartFailure() error {
	// startInbound has released lifecycleAccess before returning. Diagnostics
	// and interface callbacks inspect the resources being torn down under this
	// lock, just as they do during a regular Close.
	i.lifecycleAccess.Lock()
	defer i.lifecycleAccess.Unlock()
	return i.closeResources()
}

func (i *Inbound) closeResources() error {
	monitorErr := i.stopInboundWorkers()
	sharedRewriteErr := i.closeSharedRewriteOwner()
	dataPlane := i.takeTCDataPlane()
	disableErr := error(nil)
	if dataPlane != nil {
		disableErr = dataPlane.Disable()
	}
	cgroupErr := i.closeCgroupBackendOwner()
	listenerErr, udpNATErr, udpReplySocketErr := i.closeUDPResources()
	dataPlaneErr := i.closeTakenTCDataPlane(dataPlane)
	// Failed detaches retain their owner and dependencies for the next Close.
	// In particular, removing redirect routes or self-bypass while a hook is
	// still attached can redirect traffic into a dead path or capture ourselves.
	if i.hasDataPlaneOwners() {
		return E.Errors(monitorErr, sharedRewriteErr, disableErr, listenerErr, udpNATErr, udpReplySocketErr, dataPlaneErr, cgroupErr)
	}
	namespaceErr := error(nil)
	i.tcNamespaceAccess.Lock()
	if i.tcNamespace != nil {
		namespaceErr = i.tcNamespace.Close()
		i.tcNamespace = nil
	}
	i.tcNamespaceAccess.Unlock()
	routeErr := i.removeLocalRoutes()
	selfBypassErr := error(nil)
	if i.selfBypass != nil {
		ebpfsocket.Clear(i.networkManager, i.selfBypass)
		selfBypassErr = i.selfBypass.Close()
		if i.selfBypass.IsClosed() {
			i.selfBypass = nil
		} else if selfBypassErr == nil {
			selfBypassErr = E.New("eBPF self-bypass remained open after close")
		}
	}
	processTrackerErr := i.stopProcessTracker()
	processTrackerRollbackErr := error(nil)
	if i.processTrackerRollback != nil {
		i.processTrackerRollback, processTrackerRollbackErr = closeProcessTrackerOwner(i.processTrackerRollback)
	}
	return E.Errors(monitorErr, sharedRewriteErr, disableErr, listenerErr, udpNATErr, udpReplySocketErr, dataPlaneErr, namespaceErr, cgroupErr, routeErr, processTrackerErr, processTrackerRollbackErr, selfBypassErr)
}

func (i *Inbound) stopInboundWorkers() error {
	i.stopTCAssignmentJanitor()
	monitorErr := i.stopTCInterfaceMonitor()
	i.stopBypassRuleSets()
	return monitorErr
}

func (i *Inbound) closeUDPResources() (listenerErr, udpNATErr, udpReplySocketErr error) {
	listenerErr = i.closeListeners()
	udpNATErr = i.udpNat.Close()
	i.udpReplySockets.stopSweeper()
	udpReplySocketErr = i.udpReplySockets.close()
	return
}

func (i *Inbound) stopProcessTracker() error {
	// Keep a failed close available for cleanup retries only.
	i.processOwners.Store(nil)
	var err error
	i.processTracker, err = closeProcessTrackerOwner(i.processTracker)
	return err
}

func closeProcessTrackerOwner(tracker processTrackerOwner) (processTrackerOwner, error) {
	if tracker == nil {
		return nil, nil
	}
	closeErr := tracker.Close()
	if tracker.IsClosed() {
		return nil, closeErr
	}
	if closeErr == nil {
		closeErr = E.New("eBPF process tracker remained open after close")
	}
	return tracker, closeErr
}

// A partially detached TC runtime can still own links after its backend is gone.
func (i *Inbound) hasDataPlaneOwners() bool {
	return i.tcDataPlaneInstance() != nil || i.cgroupBackendInstance() != nil || i.sharedRewriteInstance() != nil
}
