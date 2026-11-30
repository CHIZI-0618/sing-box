//go:build with_ebpf && (linux || android)

package ebpf

import (
	"time"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	ebpfRuntime "github.com/CHIZI-0618/sing-ebpf/runtime"
)

const maintenanceMaxFailures = 5

var dataPlaneMaintenanceSchedule = ebpfRuntime.MaintenanceSchedule{
	Watchdog:     time.Minute,
	Continuation: 100 * time.Millisecond,
	Cooldown:     5 * time.Second,
	Pressure:     time.Second,
	MaxFailures:  maintenanceMaxFailures,
}

type maintenanceJob struct {
	runtime *ebpfRuntime.MaintenanceJob
}

func newMaintenanceJob(config ebpfRuntime.MaintenanceSchedule) maintenanceJob {
	return maintenanceJob{runtime: ebpfRuntime.NewMaintenanceJob(config)}
}

func (j *maintenanceJob) channel() <-chan time.Time {
	return j.runtime.Channel()
}

func (j *maintenanceJob) acknowledge() {
	j.runtime.Acknowledge()
}

func (j *maintenanceJob) ready(now time.Time) bool {
	return j.runtime.Ready(now)
}

func (j *maintenanceJob) finish(now time.Time, complete, pressure bool, err error) {
	j.runtime.Finish(now, complete, pressure, err)
}

func (j *maintenanceJob) stop() {
	j.runtime.Stop()
}

func updateMapPressure(
	active bool,
	belowExitRounds uint32,
	usage commonEBPF.MapUsage,
	enterPercent uint64,
	exitPercent uint64,
	exitRounds uint32,
) (bool, uint32, bool, bool) {
	return ebpfRuntime.UpdateMapPressure(active, belowExitRounds, usage, ebpfRuntime.MapPressureHysteresis{
		EnterPercent: enterPercent,
		ExitPercent:  exitPercent,
		ExitRounds:   exitRounds,
	})
}
