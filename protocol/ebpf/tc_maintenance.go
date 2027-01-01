//go:build with_ebpf && (linux || android)

package ebpf

import (
	"context"
	"time"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	ebpfRuntime "github.com/CHIZI-0618/sing-ebpf/runtime"
)

// startTCAssignmentJanitor owns the TC assignment side of the same bounded
// maintenance model used by shared packet-rewrite. It is event-woken for
// observed assignment activity, periodically checks pressure for kernel-only
// updates, and immediately continues a partial fallback traversal.
func (i *Inbound) startTCAssignmentJanitor() {
	i.tcAssignmentJanitorAccess.Lock()
	defer i.tcAssignmentJanitorAccess.Unlock()
	if i.tcAssignmentJanitorCancel != nil || i.tcBackend() == nil {
		return
	}
	ctx, cancel := context.WithCancel(i.ctx)
	done := make(chan struct{})
	i.tcAssignmentJanitorCancel = cancel
	i.tcAssignmentJanitorDone = done
	go i.runTCAssignmentJanitor(ctx, done)
}

func (i *Inbound) stopTCAssignmentJanitor() {
	i.tcAssignmentJanitorAccess.Lock()
	if i.tcAssignmentJanitorCancel == nil {
		i.tcAssignmentJanitorAccess.Unlock()
		return
	}
	cancel := i.tcAssignmentJanitorCancel
	done := i.tcAssignmentJanitorDone
	i.tcAssignmentJanitorCancel = nil
	i.tcAssignmentJanitorDone = nil
	i.tcAssignmentJanitorAccess.Unlock()
	cancel()
	<-done
}

func (i *Inbound) requestTCAssignmentMaintenance() {
	if i.tcAssignmentWake == nil {
		return
	}
	select {
	case i.tcAssignmentWake <- struct{}{}:
	default:
	}
}

func (i *Inbound) runTCAssignmentJanitor(ctx context.Context, done chan<- struct{}) {
	defer close(done)

	i.flowMaintenance.Run(ctx, i.flowMaintenanceOptions())
}

func (i *Inbound) flowMaintenanceOptions() ebpfRuntime.FlowMaintenanceOptions {
	return ebpfRuntime.FlowMaintenanceOptions{
		TC: i.tcBackend, TCWake: i.tcAssignmentWake,
		OnTCError:    func(err error) { i.interfaceWarnings.reconcile.warn(i.logger, "sweep TC eBPF assignments: ", err) },
		OnTCPressure: i.pressureLogger("tc_map_pressure"),
	}
}

func (i *Inbound) pressureLogger(event string) func(commonEBPF.MapUsage, bool, time.Duration) {
	return func(usage commonEBPF.MapUsage, active bool, maxIdle time.Duration) {
		fields := map[string]any{"entries": usage.Entries, "capacity": usage.Capacity}
		if active {
			fields["max_idle"] = maxIdle.String()
			i.logger.Warn("eBPF ", ebpfStructuredEvent(event, fields))
		} else {
			i.logger.Info("eBPF ", ebpfStructuredEvent(event+"_cleared", fields))
		}
	}
}
