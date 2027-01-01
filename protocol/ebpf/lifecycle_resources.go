//go:build with_ebpf && (linux || android)

package ebpf

import (
	"net/netip"
	"runtime"
	"sync"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	E "github.com/sagernet/sing/common/exceptions"
)

type cgroupOwner struct {
	cgroupBackend       *commonEBPF.CgroupBackend
	cgroupBackendAccess sync.RWMutex
}

// cgroupBackendCloser is the part of a retained backend the reclaim needs, so
// the decision can be exercised without loading one.
type cgroupBackendCloser interface {
	Close() error
	IsClosed() bool
	CgroupPath() string
}

// reclaimCgroupBackendState retries the close of a retained backend and reports
// whether it finished. It is a variable so tests can drive both outcomes.
var reclaimCgroupBackendState = func(backend cgroupBackendCloser) (bool, error) {
	closeErr := backend.Close()
	if backend.IsClosed() {
		return true, closeErr
	}
	return false, E.Errors(
		E.New("cgroup eBPF backend from a previous run is still attached to ", backend.CgroupPath()),
		closeErr,
	)

}

// Retry before preparing another backend. A failed detach still owns the
// cgroup lock and must survive even when the configured path changes.
func (i *cgroupOwner) reclaimCgroupBackend() error {
	retained := i.takeCgroupBackend()
	if retained == nil {
		return nil
	}
	reclaimed, err := reclaimCgroupBackendState(retained)
	if !reclaimed {
		i.setCgroupBackend(retained)
	}
	return err
}

func (i *cgroupOwner) cgroupBackendInstance() *commonEBPF.CgroupBackend {
	i.cgroupBackendAccess.RLock()
	defer i.cgroupBackendAccess.RUnlock()
	return i.cgroupBackend
}

func (i *cgroupOwner) setCgroupBackend(backend *commonEBPF.CgroupBackend) {
	i.cgroupBackendAccess.Lock()
	i.cgroupBackend = backend
	i.cgroupBackendAccess.Unlock()
}

func (i *cgroupOwner) takeCgroupBackend() *commonEBPF.CgroupBackend {
	i.cgroupBackendAccess.Lock()
	backend := i.cgroupBackend
	i.cgroupBackend = nil
	i.cgroupBackendAccess.Unlock()
	return backend
}

func (i *Inbound) prepareCgroupBackend() error {
	if err := i.reclaimCgroupBackend(); err != nil {
		return err
	}
	mapCapacity := commonEBPF.DefaultCgroupMapCapacity()
	if runtime.GOOS == "android" {
		mapCapacity = commonEBPF.CompactCgroupMapCapacity()
	}
	backendConfig := commonEBPF.CgroupConfig{
		Path:         i.dataPlanes.cgroupPath,
		FilterNetns:  i.filterNetns,
		EnableTCP:    i.enableTCP,
		EnableUDP:    i.enableUDP,
		EnableIPv6:   i.cgroupIPv6Enabled(),
		RedirectIPv4: i.redirectIPv4Prefix,
		RedirectIPv6: i.redirectIPv6Prefix,
		MapCapacity:  mapCapacity,
		UDPTimeout:   i.udpTimeout,
		Policy:       i.compiledPolicy,
		BypassMarks:  i.bypassMarks,
		SelfBypass:   i.selfBypass,
	}
	if i.filterNetns {
		cookie, err := i.listeners.networkNamespaceCookie()
		if err != nil {
			return E.Cause(err, "initialize cgroup network namespace filter")
		}
		backendConfig.NetnsCookie = cookie
	}
	backend, err := commonEBPF.PrepareCgroup(backendConfig)
	if err != nil {
		return err
	}
	i.setCgroupBackend(backend)
	return nil
}

func (i *Inbound) isCgroupRedirectAddress(address netip.Addr) bool {
	address = address.Unmap()
	if address.Is4() {
		return i.redirectIPv4Prefix.IsValid() && i.redirectIPv4Prefix.Contains(address)
	}
	return address.Is6() && i.redirectIPv6Prefix.IsValid() && i.redirectIPv6Prefix.Contains(address)
}

func (i *Inbound) closeCgroupBackendOwner() error {
	backend := i.takeCgroupBackend()
	if backend == nil {
		return nil
	}
	i.stopCgroupRecoveryScheduler()
	closeErr := backend.Close()
	i.cgroupReleaseWait.Wait()
	// A legacy cgroup attachment belongs to the cgroup rather than the program
	// handle. Keep the backend owner when detach failed so a later Close can
	// retry it instead of leaving an attached program with no owner.
	if !backend.IsClosed() {
		i.setCgroupBackend(backend)
		if closeErr == nil {
			closeErr = E.New("cgroup eBPF backend remained open after close")
		}
	}
	return closeErr
}
