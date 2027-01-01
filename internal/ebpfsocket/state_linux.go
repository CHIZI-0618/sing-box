//go:build with_ebpf && (linux || android)

package ebpfsocket

import (
	"sync"
	"sync/atomic"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	E "github.com/sagernet/sing/common/exceptions"
)

func (r *State) EBPFSelfBypassRegistry() commonEBPF.SocketRegistry {
	tracker := r.tracker.Load()
	if tracker == nil {
		return nil
	}
	return tracker
}

// State is embedded by the network manager on platforms with eBPF.
type State struct {
	// access serializes the hand-over between the inbound claiming the
	// tracker and the box closing it while unclaimed.
	access            sync.Mutex
	tracker           atomic.Pointer[commonEBPF.SelfBypass]
	claimed           bool
	localSocketAssign atomic.Bool
}

func (r *State) SetEBPFSelfBypass(tracker *commonEBPF.SelfBypass) error {
	if tracker == nil {
		return E.New("invalid eBPF self-bypass tracker")
	}
	r.access.Lock()
	defer r.access.Unlock()
	if current := r.tracker.Load(); current != nil && current != tracker {
		return E.New("eBPF self-bypass tracker is already configured")
	}
	r.tracker.Store(tracker)
	return nil
}

// ClaimEBPFSelfBypass hands the tracker over to the inbound that registered
// its cleanup with the lifecycle scope. The inbound then owns it, including
// resources it retains after a failed detach. It reports false when the box
// has already closed the tracker.
func (r *State) ClaimEBPFSelfBypass(tracker *commonEBPF.SelfBypass) bool {
	r.access.Lock()
	defer r.access.Unlock()
	if tracker == nil || r.tracker.Load() != tracker {
		return false
	}
	r.claimed = true
	return true
}

// CloseUnclaimedEBPFSelfBypass closes a tracker that no inbound has claimed,
// as when the box closes before its eBPF inbound initializes. Dials made in
// the meantime may already have created its kernel map.
func (r *State) CloseUnclaimedEBPFSelfBypass() error {
	r.access.Lock()
	if r.claimed {
		r.access.Unlock()
		return nil
	}
	tracker := r.tracker.Swap(nil)
	if tracker != nil {
		r.localSocketAssign.Store(false)
	}
	r.access.Unlock()
	if tracker == nil {
		return nil
	}
	return tracker.Close()
}

func (r *State) EBPFSelfBypass() *commonEBPF.SelfBypass {
	return r.tracker.Load()
}

func (r *State) SetEBPFLocalSocketAssign(enabled bool) {
	r.localSocketAssign.Store(enabled)
}

func (r *State) EBPFLocalSocketAssign() bool {
	return r.localSocketAssign.Load()
}

func (r *State) ClearEBPFSelfBypass(tracker *commonEBPF.SelfBypass) {
	r.access.Lock()
	defer r.access.Unlock()
	if tracker != nil && r.tracker.CompareAndSwap(tracker, nil) {
		r.claimed = false
		r.localSocketAssign.Store(false)
	}
}
