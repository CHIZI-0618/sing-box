//go:build with_ebpf && (linux || android)

package ebpf

import (
	"context"
	"maps"
	"slices"
	"time"

	"github.com/sagernet/sing-box/adapter"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
)

// EBPFDiagnostics exposes a request-driven snapshot through the sing-box API.
// The adapter form keeps daemon and service/api independent of this optional
// build-tagged package and of sing-ebpf's concrete types.
func (i *Inbound) EBPFDiagnostics() adapter.EBPFRuntimeDiagnostics {
	i.diagnosticsAPIAccess.Lock()
	now := time.Now()
	if i.diagnosticsAPIAt.IsZero() || now.Sub(i.diagnosticsAPIAt) >= ebpfDiagnosticsAPICacheTTL {
		i.diagnosticsAPIValue = adapter.EBPFRuntimeDiagnostics(i.Diagnostics())
		i.diagnosticsAPIAt = now
	}
	snapshot := i.diagnosticsAPIValue
	i.diagnosticsAPIAccess.Unlock()
	// Only the private snapshot is shared. Callers own every mutable field.
	return diagnosticsForAPI(EBPFDiagnostics(snapshot))
}

func cloneValue[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func diagnosticsForAPI(diagnostics EBPFDiagnostics) adapter.EBPFRuntimeDiagnostics {
	result := adapter.EBPFRuntimeDiagnostics(diagnostics)
	result.CounterSamples = slices.Clone(diagnostics.CounterSamples)
	result.WaitingRoles = slices.Clone(diagnostics.WaitingRoles)
	result.WaitingInterfaces = slices.Clone(diagnostics.WaitingInterfaces)
	result.Attachments = slices.Clone(diagnostics.Attachments)
	result.Selections = cloneBackendSelections(diagnostics.Selections)
	for index := range result.Attachments {
		result.Attachments[index].Selections = cloneBackendSelections(result.Attachments[index].Selections)
	}
	result.SelfBypass.FallbackAttempts = slices.Clone(diagnostics.SelfBypass.FallbackAttempts)
	result.Local.BypassRuleSet = cloneBypassRuleSetDiagnostics(diagnostics.Local.BypassRuleSet)
	result.Shared.BypassRuleSet = cloneBypassRuleSetDiagnostics(diagnostics.Shared.BypassRuleSet)
	result.UDP.Receive = slices.Clone(diagnostics.UDP.Receive)
	result.SelfBypass.ReclaimLastAt = cloneValue(diagnostics.SelfBypass.ReclaimLastAt)
	result.TC.LastHealthCheckAt = cloneValue(diagnostics.TC.LastHealthCheckAt)
	result.TC.LastReconcileAt = cloneValue(diagnostics.TC.LastReconcileAt)
	result.TC.Assignment.LastAt = cloneValue(diagnostics.TC.Assignment.LastAt)
	result.TC.Assignment.PartialAt = cloneValue(diagnostics.TC.Assignment.PartialAt)
	result.Recovery.CgroupReclaim = cloneValue(diagnostics.Recovery.CgroupReclaim)
	result.Recovery.CgroupQueueOverflowAt = cloneValue(diagnostics.Recovery.CgroupQueueOverflowAt)
	result.Recovery.LastErrorAt = cloneValue(diagnostics.Recovery.LastErrorAt)
	result.Recovery.LastRecoveryAt = cloneValue(diagnostics.Recovery.LastRecoveryAt)
	result.Recovery.NextRetryAt = cloneValue(diagnostics.Recovery.NextRetryAt)
	return result
}

func cloneBackendSelections(states map[string]adapter.EBPFBackendSelection) map[string]adapter.EBPFBackendSelection {
	result := maps.Clone(states)
	for name, state := range states {
		state.FallbackAttempts = slices.Clone(state.FallbackAttempts)
		result[name] = state
	}
	return result
}

func cloneBypassRuleSetDiagnostics(diagnostics adapter.EBPFBypassRuleSetDiagnostics) adapter.EBPFBypassRuleSetDiagnostics {
	diagnostics.BackendState = maps.Clone(diagnostics.BackendState)
	return diagnostics
}

func (i *Inbound) EBPFKernelRuntime(ctx context.Context) adapter.EBPFKernelRuntimeDiagnostics {
	i.kernelRuntimeAPIOnce.Do(func() { i.kernelRuntimeAPIGate = make(chan struct{}, 1) })
	select {
	case i.kernelRuntimeAPIGate <- struct{}{}:
		defer func() { <-i.kernelRuntimeAPIGate }()
	case <-ctx.Done():
		return kernelRuntimeForAPI(time.Now(), commonEBPF.RuntimeState{MapOccupancy: commonEBPF.MapOccupancyReport{Status: "unknown", Error: ctx.Err().Error()}})
	}
	now := time.Now()
	if err := ctx.Err(); err != nil {
		return kernelRuntimeForAPI(now, commonEBPF.RuntimeState{MapOccupancy: commonEBPF.MapOccupancyReport{Status: "unknown", Error: err.Error()}})
	}
	if !i.kernelRuntimeAPIAt.IsZero() && now.Sub(i.kernelRuntimeAPIAt) < 5*time.Second {
		return cloneKernelRuntime(i.kernelRuntimeAPIValue)
	}
	// Snapshot handles while lifecycle ownership is stable, then enumerate only
	// those IDs outside the lifecycle lock.
	i.lifecycleAccess.Lock()
	owners := []kernelRuntimeOwner{
		i.cgroupBackendInstance(),
		i.tcDataPlaneInstance(),
		i.selfBypass,
	}
	if tracker, ok := i.processTracker.(kernelRuntimeOwner); ok {
		owners = append(owners, tracker)
	}
	if shared := i.sharedRewriteInstance(); shared != nil {
		owners = append(owners, shared.sharedBackendInstance())
	}
	i.lifecycleAccess.Unlock()
	diagnostics := kernelRuntimeForAPI(now, inspectKernelRuntimeOwners(ctx, owners...))
	// A caller cancelling a scan must not poison the cache for other callers.
	if ctx.Err() == nil {
		i.kernelRuntimeAPIAt = time.Now()
		i.kernelRuntimeAPIValue = cloneKernelRuntime(diagnostics)
	}
	return diagnostics
}

func kernelRuntimeForAPI(observedAt time.Time, runtimeState commonEBPF.RuntimeState) adapter.EBPFKernelRuntimeDiagnostics {
	programs := make([]adapter.EBPFProgramDiagnostics, 0, len(runtimeState.Programs))
	for _, program := range runtimeState.Programs {
		mapIDs := make([]uint32, len(program.MapIDs))
		for index, mapID := range program.MapIDs {
			mapIDs[index] = uint32(mapID)
		}
		programs = append(programs, adapter.EBPFProgramDiagnostics{
			ID:       uint32(program.ID),
			Name:     program.Name,
			Type:     program.Type.String(),
			MapCount: program.MapCount,
			MapIDs:   mapIDs,
		})
	}
	maps := make([]adapter.EBPFMapDiagnostics, 0, len(runtimeState.MapOccupancy.Maps))
	for _, item := range runtimeState.MapOccupancy.Maps {
		var breakdown []adapter.EBPFMapEntryCount
		for _, count := range item.EntryBreakdown {
			breakdown = append(breakdown, adapter.EBPFMapEntryCount{Kind: count.Kind, Entries: count.Entries})
		}
		maps = append(maps, adapter.EBPFMapDiagnostics{
			Metadata:            adapter.EBPFMapSemantics(item.Metadata),
			ID:                  uint32(item.ID),
			Name:                item.Name,
			Category:            string(item.Category),
			Type:                item.Type,
			MaxEntries:          item.MaxEntries,
			KeySize:             item.KeySize,
			ValueSize:           item.ValueSize,
			Flags:               item.Flags,
			Entries:             item.Entries,
			Supported:           item.Supported,
			Error:               item.Error,
			Pressure:            item.Pressure,
			OccupancyMode:       item.OccupancyMode,
			EvictionMode:        item.EvictionMode,
			AdmissionCritical:   item.AdmissionCritical,
			AllocationMode:      item.AllocationMode,
			OccupancyReason:     item.OccupancyReason,
			ObservationFallback: item.ObservationFallback,
			EntryBreakdown:      breakdown,
		})
	}
	diagnostics := adapter.EBPFKernelRuntimeDiagnostics{
		ObservedAt: observedAt,
		Programs:   programs,
		MapOccupancy: adapter.EBPFMapOccupancyDiagnostics{
			Status: runtimeState.MapOccupancy.Status,
			Maps:   maps,
			Error:  runtimeState.MapOccupancy.Error,
		},
	}
	if runtimeState.ProgramsError != nil {
		diagnostics.ProgramsError = runtimeState.ProgramsError.Error()
	}
	return diagnostics
}

func cloneKernelRuntime(d adapter.EBPFKernelRuntimeDiagnostics) adapter.EBPFKernelRuntimeDiagnostics {
	d.Programs = slices.Clone(d.Programs)
	for n, p := range d.Programs {
		d.Programs[n].MapIDs = slices.Clone(p.MapIDs)
	}
	d.MapOccupancy.Maps = slices.Clone(d.MapOccupancy.Maps)
	for n, m := range d.MapOccupancy.Maps {
		d.MapOccupancy.Maps[n].EntryBreakdown = slices.Clone(m.EntryBreakdown)
	}
	return d
}
