//go:build with_ebpf && (linux || android)

package ebpf

import (
	"os"
	"testing"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/process"
)

type processLevelRouter struct {
	adapter.Router
	level process.FindLevel
}

func (r *processLevelRouter) FindProcessLevel() process.FindLevel { return r.level }

type processLevelTracker struct {
	processTrackerOwner
	owner   commonEBPF.ProcessSocketOwner
	lookups int
}

func (t *processLevelTracker) LookupOwner(uint64) (commonEBPF.ProcessSocketOwner, error) {
	t.lookups++
	return t.owner, nil
}

func TestProcessLookupFollowsRuleLevel(t *testing.T) {
	router := &processLevelRouter{level: process.FindLevelOwner}
	tracker := &processLevelTracker{owner: commonEBPF.ProcessSocketOwner{ProcessID: uint32(os.Getpid()), UserID: uint32(os.Getuid())}}
	i := &Inbound{router: router, networkManager: &testNetworkManager{}}
	i.processInfoCache = newProcessInfoCache()
	i.setProcessTracker(tracker)
	owner := i.lookupProcessInfo(1)
	if owner == nil || owner.ProcessID != tracker.owner.ProcessID || len(owner.ProcessPaths) != 0 {
		t.Fatalf("owner-only result: %+v", owner)
	}
	router.level = process.FindLevelPath
	if got := i.lookupProcessInfo(2); got == nil || len(got.ProcessPaths) == 0 {
		t.Fatalf("owner-only cache entry masked path: %+v", got)
	}
	tracker.owner.ProcessID = 0
	if got := i.lookupProcessInfo(3); got != nil {
		t.Fatalf("unmapped PID prevented router fallback: %+v", got)
	}
	router.level = process.FindLevelOwner
	if got := i.lookupProcessInfo(4); got == nil || got.UserId != int32(os.Getuid()) || got.ProcessID != 0 {
		t.Fatalf("unmapped UID lookup: %+v", got)
	}
	router.level = process.FindLevelNone
	if got := i.lookupProcessInfo(5); got != nil || tracker.lookups != 4 {
		t.Fatalf("disabled process lookup: %+v, calls=%d", got, tracker.lookups)
	}
}
