//go:build with_ebpf && (linux || android)

package ebpf

import (
	"context"
	"time"

	"github.com/sagernet/sing-box/adapter"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
)

// EBPFDiagnostics exposes a request-driven snapshot through the sing-box API.
// The adapter form keeps daemon and service/api independent of this optional
// build-tagged package and of sing-ebpf's concrete types.
func (i *Inbound) EBPFDiagnostics() adapter.EBPFRuntimeDiagnostics {
	now := time.Now()
	i.diagnosticsAPIAccess.Lock()
	defer i.diagnosticsAPIAccess.Unlock()
	if !i.diagnosticsAPIAt.IsZero() && now.Sub(i.diagnosticsAPIAt) < ebpfDiagnosticsAPICacheTTL {
		return i.diagnosticsAPIValue
	}
	diagnostics := diagnosticsForAPI(i.Diagnostics())
	i.diagnosticsAPIAt = now
	i.diagnosticsAPIValue = diagnostics
	return diagnostics
}

func diagnosticsForAPI(diagnostics EBPFDiagnostics) adapter.EBPFRuntimeDiagnostics {
	result := adapter.EBPFRuntimeDiagnostics{
		InstanceID:                      diagnostics.InstanceID,
		CounterSamples:                  diagnostics.CounterSamples,
		SchemaVersion:                   diagnostics.SchemaVersion,
		ObservedAt:                      diagnostics.ObservedAt,
		Tag:                             diagnostics.Tag,
		State:                           diagnostics.State,
		LocalEnabled:                    diagnostics.LocalEnabled,
		LocalDataPlane:                  diagnostics.LocalDataPlane,
		LocalCgroupAttachMode:           diagnostics.LocalCgroupAttachMode,
		LocalSelfBypassDecision:         diagnostics.LocalSelfBypassDecision,
		LocalSelfBypassProducer:         diagnostics.LocalSelfBypassProducer,
		LocalSelfBypassVisibility:       diagnostics.LocalSelfBypassVisibility,
		LocalSelfBypassCleanup:          diagnostics.LocalSelfBypassCleanup,
		LocalSelfBypassReclaim:          diagnostics.LocalSelfBypassReclaim,
		LocalSelfBypassAttachment:       diagnostics.LocalSelfBypassAttachment,
		LocalSelfBypassFallbackReason:   diagnostics.LocalSelfBypassFallbackReason,
		LocalSelfBypassReclaimAttempts:  diagnostics.LocalSelfBypassReclaimAttempts,
		LocalSelfBypassReclaimedSockets: diagnostics.LocalSelfBypassReclaimedSockets,
		LocalSelfBypassReclaimFailures:  diagnostics.LocalSelfBypassReclaimFailures,
		LocalSelfBypassStorageFailures:  diagnostics.LocalSelfBypassStorageFailures,
		LocalSelfBypassCookieFallbacks:  diagnostics.LocalSelfBypassCookieFallbacks,
		LocalUDPCleanupMode:             diagnostics.LocalUDPCleanupMode,
		LocalUDPUserspaceCleanupMode:    diagnostics.LocalUDPUserspaceCleanupMode,
		LocalUDPStorageMode:             diagnostics.LocalUDPStorageMode,
		LocalUDPTimeMode:                diagnostics.LocalUDPTimeMode,
		LocalUDPState:                   diagnostics.LocalUDPState,
		LocalUDPRecoveryMode:            diagnostics.LocalUDPRecoveryMode,
		LocalUDPMapPressure:             diagnostics.LocalUDPMapPressure,
		LocalUDPNetworkGeneration:       diagnostics.LocalUDPNetworkGeneration,
		LocalUDPReleaseObserver:         diagnostics.LocalUDPReleaseObserver,
		LocalUDPReleaseFallbackReason:   diagnostics.LocalUDPReleaseFallbackReason,
		LocalUDPReleaseProgram:          diagnostics.LocalUDPReleaseProgram,
		SharedEnabled:                   diagnostics.SharedEnabled,
		SharedDataPlane:                 diagnostics.SharedDataPlane,
		FakeIPICMPReply:                 diagnostics.FakeIPICMPReply,
		TCBackendMode:                   diagnostics.TCBackendMode,
		TCListenerLookupMode:            diagnostics.TCListenerLookupMode,
		TCAttachmentMode:                diagnostics.TCAttachmentMode,
		TCDeliveryInterface:             diagnostics.TCDeliveryInterface,
		TCNetworkNamespace:              diagnostics.TCNetworkNamespace,
		TCDeliveryInterfaceIndex:        diagnostics.TCDeliveryInterfaceIndex,
		TCRoutingMark:                   diagnostics.TCRoutingMark,
		TCRoutingTable:                  diagnostics.TCRoutingTable,
		TCRoutingPriority:               diagnostics.TCRoutingPriority,
		TCRoutingSlot:                   diagnostics.TCRoutingSlot,
		TCAttachmentCount:               diagnostics.TCAttachmentCount,
		TCRetiredAttachmentCount:        diagnostics.TCRetiredAttachmentCount,
		TCRetiredDeliveryCount:          diagnostics.TCRetiredDeliveryCount,
		TCRequiresRebuild:               diagnostics.TCRequiresRebuild,
		TCHealthStatus:                  diagnostics.TCHealthStatus,
		TCLastHealthCheckAt:             diagnostics.TCLastHealthCheckAt,
		TCLastReconcileAt:               diagnostics.TCLastReconcileAt,
		TCNetworkGeneration:             diagnostics.TCNetworkGeneration,
		TCReturnSweepEntries:            diagnostics.TCReturnSweepEntries,
		TCAssignmentSampledPeak:         diagnostics.TCAssignmentSampledPeak,
		TCReturnSampledPeak:             diagnostics.TCReturnSampledPeak,
		TCReturnSweepCapacity:           diagnostics.TCReturnSweepCapacity,
		TCReturnSweepScanned:            diagnostics.TCReturnSweepScanned,
		TCReturnSweepRemoved:            diagnostics.TCReturnSweepRemoved,
		TCAssignmentSweepUsageKnown:     diagnostics.TCAssignmentSweepUsageKnown,
		TCReturnSweepUsageKnown:         diagnostics.TCReturnSweepUsageKnown,
		TCAssignmentSweepFailureMap:     diagnostics.TCAssignmentSweepFailureMap,
		TCAssignmentSweepScanned:        diagnostics.TCAssignmentSweepScanned,
		TCAssignmentSweepRemoved:        diagnostics.TCAssignmentSweepRemoved,
		TCAssignmentSweepMissing:        diagnostics.TCAssignmentSweepMissing,
		TCAssignmentSweepSuperseded:     diagnostics.TCAssignmentSweepSuperseded,
		TCAssignmentSweepInFlight:       diagnostics.TCAssignmentSweepInFlight,
		TCAssignmentSweepComplete:       diagnostics.TCAssignmentSweepComplete,
		TCAssignmentSweepEntries:        diagnostics.TCAssignmentSweepEntries,
		TCAssignmentSweepCapacity:       diagnostics.TCAssignmentSweepCapacity,
		TCAssignmentSweepPressure:       diagnostics.TCAssignmentSweepPressure,
		TCAssignmentSweepRuns:           diagnostics.TCAssignmentSweepRuns,
		TCAssignmentSweepPartial:        diagnostics.TCAssignmentSweepPartial,
		TCAssignmentSweepFailure:        diagnostics.TCAssignmentSweepFailure,
		TCAssignmentSweepLastAt:         diagnostics.TCAssignmentSweepLastAt,
		TCAssignmentSweepPartialAt:      diagnostics.TCAssignmentSweepPartialAt,
		CgroupRecoveryRingbufDrops:      diagnostics.CgroupRecoveryRingbufDrops,
		CgroupRecoveryQueueOverflows:    diagnostics.CgroupRecoveryQueueOverflows,
		CgroupRecoveryQueueOverflowAt:   diagnostics.CgroupRecoveryQueueOverflowAt,
		WaitingRoles:                    append([]string(nil), diagnostics.WaitingRoles...),
		WaitingInterfaces:               append([]string(nil), diagnostics.WaitingInterfaces...),
		Attachments:                     append([]adapter.EBPFAttachmentDiagnostics(nil), diagnostics.Attachments...),
		LastError:                       diagnostics.LastError,
		CurrentIssue:                    diagnostics.CurrentIssue,
		LastErrorAt:                     diagnostics.LastErrorAt,
		LastRecoveryAt:                  diagnostics.LastRecoveryAt,
		RecoveryPending:                 diagnostics.RecoveryPending,
		RecoveryUnrecoverable:           diagnostics.RecoveryUnrecoverable,
		NextRetryAt:                     diagnostics.NextRetryAt,
		LocalBypassRuleSet:              cloneBypassRuleSetDiagnostics(diagnostics.LocalBypassRuleSet),
		SharedBypassRuleSet:             cloneBypassRuleSetDiagnostics(diagnostics.SharedBypassRuleSet),
		PolicyEpoch:                     diagnostics.PolicyEpoch,
		UDPSessionCount:                 diagnostics.UDPSessionCount,
		UDPNAT:                          diagnostics.UDPNAT,
		UDPReplySockets:                 diagnostics.UDPReplySockets,
		Counters:                        diagnostics.Counters,
	}
	result.LocalSelfBypassReclaimLastAt = diagnostics.LocalSelfBypassReclaimLastAt
	result.LocalSelfBypassFallbackAttempts = append([]adapter.EBPFSelfBypassFallbackAttempt(nil), diagnostics.LocalSelfBypassFallbackAttempts...)
	return result
}

func cloneBypassRuleSetDiagnostics(diagnostics adapter.EBPFBypassRuleSetDiagnostics) adapter.EBPFBypassRuleSetDiagnostics {
	states := diagnostics.BackendState
	diagnostics.BackendState = make(map[string]adapter.EBPFBypassRuleSetBackendState, len(states))
	for name, state := range states {
		diagnostics.BackendState[name] = state
	}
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
		return i.kernelRuntimeAPIValue
	}
	// Snapshot handles while lifecycle ownership is stable, then enumerate only
	// those IDs outside the lifecycle lock.
	i.lifecycleAccess.Lock()
	owners := []kernelRuntimeOwner{
		i.cgroupBackendInstance(),
		i.tcBackend(),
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
		i.kernelRuntimeAPIValue = diagnostics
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
			ID:                uint32(item.ID),
			Name:              item.Name,
			Category:          string(item.Category),
			Type:              item.Type,
			MaxEntries:        item.MaxEntries,
			KeySize:           item.KeySize,
			ValueSize:         item.ValueSize,
			Flags:             item.Flags,
			Entries:           item.Entries,
			Supported:         item.Supported,
			Error:             item.Error,
			Pressure:          item.Pressure,
			OccupancyMode:     item.OccupancyMode,
			EvictionMode:      item.EvictionMode,
			AdmissionCritical: item.AdmissionCritical,
			AllocationMode:    item.AllocationMode,
			OccupancyReason:   item.OccupancyReason,
			EntryBreakdown:    breakdown,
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

// Diagnostics reports this inbound's current interception state. Safe to
// call concurrently with normal operation; every field is read through the
// same locks the running data plane itself uses, so this never blocks
// longer than one of those already does elsewhere.
