//go:build with_ebpf && (linux || android)

package ebpf

import (
	"errors"
	"sort"
	"time"

	"github.com/sagernet/sing-box/adapter"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
)

func (i *Inbound) sampleLocal(diagnostics *EBPFDiagnostics, runtime inboundRuntimeSnapshot) {
	if i.dataPlanes.localEnabled() {
		diagnostics.Local.DataPlane = i.dataPlanes.local.String()
		if runtime.selfBypass != nil {
			selfBypass := runtime.selfBypass.Diagnostics()
			appendBackendSelections(diagnostics.Selections, "self.", selfBypass.Selections)
			diagnostics.SelfBypass.Decision = selfBypass.DecisionBackend
			diagnostics.SelfBypass.Producer = selfBypass.ProducerBackend
			diagnostics.SelfBypass.Visibility = selfBypass.VisibilityBackend
			diagnostics.SelfBypass.Cleanup = selfBypass.CleanupBackend
			diagnostics.SelfBypass.Attachment = selfBypass.AttachmentBackend
			diagnostics.SelfBypass.Reclaim = selfBypass.ReclaimBackend
			diagnostics.SelfBypass.FallbackReason = selfBypass.FallbackReason
			diagnostics.SelfBypass.FallbackAttempts = make([]adapter.EBPFSelfBypassFallbackAttempt, 0, len(selfBypass.FallbackAttempts))
			for _, attempt := range selfBypass.FallbackAttempts {
				diagnostics.SelfBypass.FallbackAttempts = append(diagnostics.SelfBypass.FallbackAttempts, adapter.EBPFSelfBypassFallbackAttempt{
					Candidate: attempt.Candidate,
					Stage:     attempt.Stage,
					Reason:    attempt.Reason,
					Detail:    attempt.Detail,
				})
			}
			diagnostics.SelfBypass.ReclaimAttempts = selfBypass.ReclaimAttempts
			diagnostics.SelfBypass.ReclaimedSockets = selfBypass.ReclaimedSockets
			diagnostics.SelfBypass.ReclaimFailures = selfBypass.ReclaimFailures
			diagnostics.SelfBypass.StorageFailures = selfBypass.StorageWriteFails
			diagnostics.SelfBypass.CookieFallbacks = selfBypass.CookieFallbacks
			if selfBypass.ReclaimLastAt != 0 {
				lastAt := time.Unix(0, selfBypass.ReclaimLastAt)
				diagnostics.SelfBypass.ReclaimLastAt = &lastAt
			}
		}
	}
}

func (i *Inbound) sampleAttachments(diagnostics *EBPFDiagnostics, runtime inboundRuntimeSnapshot) {
	cgroup := runtime.cgroupBackend.Diagnostics()
	appendBackendSelections(diagnostics.Selections, "cgroup.", cgroup.Selections)
	if !cgroup.Closed {
		diagnostics.Local.CgroupAttachMode = cgroup.AttachMode
		diagnostics.UDP.CleanupMode = cgroup.UDP.CleanupMode
		diagnostics.UDP.UserspaceCleanupMode = cgroup.UDP.UserspaceCleanupMode
		diagnostics.UDP.StorageMode = cgroup.UDPStorage
		diagnostics.UDP.TimeMode = cgroup.UDPTime
		udpState := cgroup.UDP
		diagnostics.UDP.State = udpState.State
		diagnostics.UDP.RecoveryMode = udpState.RecoveryMode
		diagnostics.UDP.MapPressure = udpState.MapPressure
		diagnostics.UDP.NetworkGeneration = udpState.NetworkGeneration
		diagnostics.UDP.ReleaseObserver = udpState.ReleaseObserver
		diagnostics.UDP.ReleaseFallbackReason = udpState.ReleaseFallbackReason
		diagnostics.UDP.ReleaseProgram = udpState.ReleaseProgram
	}
	if i.dataPlanes.sharedEnabled() {
		diagnostics.Shared.DataPlane = i.dataPlanes.shared.String()
	}

	tcDataPlane := runtime.tcDataPlane
	if tcDataPlane != nil {
		diagnostics.Attachments = appendAttachmentDiagnostics(diagnostics.Attachments, tcDataPlane.AttachmentDiagnostics())
		tc := tcDataPlane.TCDiagnostics()
		appendBackendSelections(diagnostics.Selections, "tc.", tc.Selections)
		diagnostics.TC.ListenerLookupMode = tc.ListenerLookupMode
		diagnostics.TC.UDPListenerLookupMode = tc.UDPListenerLookupMode
		diagnostics.TC.UDPListenerLookupFallback = tc.UDPListenerLookupFallback
		diagnostics.TC.AttachmentMode = tc.AttachmentMode
		diagnostics.TC.DeliveryInterface = tc.NetworkInfo.DeliveryInterface
		diagnostics.TC.NetworkNamespace = tc.NetworkInfo.Namespace
		diagnostics.TC.DeliveryInterfaceIndex = tc.NetworkInfo.DeliveryInterfaceIndex
		diagnostics.TC.RoutingMark = tc.NetworkInfo.RoutingMark
		diagnostics.TC.RoutingTable = tc.NetworkInfo.RoutingTable
		diagnostics.TC.RoutingPriority = tc.NetworkInfo.RoutingPriority
		diagnostics.TC.RoutingSlot = tc.NetworkInfo.RoutingSlot
		diagnostics.TC.AttachmentCount = tc.AttachmentCount
		diagnostics.TC.RetiredAttachmentCount = tc.RetiredAttachmentCount
		diagnostics.TC.RetiredDeliveryCount = tc.RetiredDeliveryCount
		diagnostics.TC.RequiresRebuild = tc.RequiresRebuild
		diagnostics.TC.BackendMode = "socket_assign"
		if tc.RequiresRebuild {
			diagnostics.TC.HealthStatus = "needs_reconcile"
		} else if tc.AttachmentCount == 0 {
			diagnostics.TC.HealthStatus = "waiting_for_interface"
		} else {
			diagnostics.TC.HealthStatus = "attached"
		}
	}
	if shared := runtime.sharedRewrite; shared != nil {
		if sharedDataPlane := shared.dataPlaneInstance(); sharedDataPlane != nil {
			diagnostics.Attachments = appendAttachmentDiagnostics(diagnostics.Attachments, sharedDataPlane.AttachmentDiagnostics())
		}
	}
	if i.localCgroupEnabled() {
		if !cgroup.Closed {
			diagnostics.Attachments = append(diagnostics.Attachments, EBPFAttachmentDiagnostics{
				InterfaceName: cgroup.Path,
				Role:          "local",
				Mechanism:     "cgroup",
			})
		}
	}
	sort.Slice(diagnostics.Attachments, func(a, b int) bool {
		return diagnostics.Attachments[a].InterfaceName < diagnostics.Attachments[b].InterfaceName
	})
	diagnostics.WaitingRoles, diagnostics.WaitingInterfaces = i.waitingAttachmentDiagnostics(diagnostics.Attachments)
}

func (i *Inbound) sampleWarnings(diagnostics *EBPFDiagnostics, runtime inboundRuntimeSnapshot) {
	var lastErrorAt time.Time
	limiters := []*warningLimiter{
		&i.interfaceWarnings.inventory,
		&i.interfaceWarnings.defaultInterface,
		&i.interfaceWarnings.topology,
		&i.interfaceWarnings.infrastructure,
		&i.interfaceWarnings.hostPolicy,
		&i.interfaceWarnings.reconcile,
		&i.interfaceWarnings.fakeIPICMPRoute,
		&i.policyWarnings,
		&i.tcpWarnings,
		&i.udpWarnings.packetInfo,
		&i.udpWarnings.originalDestination,
		&i.udpWarnings.cleanup,
		&i.udpWarnings.replySocketCapacity,
	}
	if shared := runtime.sharedRewrite; shared != nil {
		limiters = append(limiters,
			&shared.tcpWarnings,
			&shared.janitorWarnings,
			&shared.udpWarnings.packetInfo,
			&shared.udpWarnings.originalDestination,
			&shared.udpWarnings.cleanup,
			&shared.udpWarnings.replySocketCapacity,
		)
	}
	for _, limiter := range limiters {
		message, at := limiter.last()
		if at.After(lastErrorAt) {
			lastErrorAt = at
			diagnostics.Recovery.LastError = message
		}
	}
	if !lastErrorAt.IsZero() {
		diagnostics.Recovery.LastErrorAt = &lastErrorAt
	}

}

func (i *Inbound) sampleRecovery(diagnostics *EBPFDiagnostics, runtime inboundRuntimeSnapshot) {
	i.diagnostics.access.Lock()
	if !i.diagnostics.lastHealthCheckAt.IsZero() {
		healthAt := i.diagnostics.lastHealthCheckAt
		diagnostics.TC.LastHealthCheckAt = &healthAt
		if !i.diagnostics.lastHealthHealthy && diagnostics.TC.HealthStatus == "attached" {
			diagnostics.TC.HealthStatus = "degraded"
		}
	}
	if !i.diagnostics.lastReconcileAt.IsZero() {
		reconcileAt := i.diagnostics.lastReconcileAt
		diagnostics.TC.LastReconcileAt = &reconcileAt
	}
	diagnostics.TC.NetworkGeneration = runtime.networkGeneration
	diagnostics.Recovery.CgroupQueueOverflows = i.cgroupRecoveryQueueOverflows.Load()
	if at := i.cgroupRecoveryQueueOverflowAt.Load(); at != 0 {
		t := time.Unix(0, at)
		diagnostics.Recovery.CgroupQueueOverflowAt = &t
	}
	if i.diagnostics.haveOutcome {
		diagnostics.Recovery.Pending = i.diagnostics.lastOutcome.general == tcSharedRewriteRecoverable ||
			i.diagnostics.lastOutcome.sharedRewrite == tcSharedRewriteRecoverable ||
			i.diagnostics.lastOutcome.bypassRuleSet == tcSharedRewriteRecoverable
		diagnostics.Recovery.Unrecoverable = i.diagnostics.lastOutcome.general == tcSharedRewriteUnrecoverable ||
			i.diagnostics.lastOutcome.sharedRewrite == tcSharedRewriteUnrecoverable ||
			i.diagnostics.lastOutcome.bypassRuleSet == tcSharedRewriteUnrecoverable
	}
	if diagnostics.TC.HealthStatus != "" {
		if diagnostics.Recovery.Unrecoverable {
			diagnostics.TC.HealthStatus = "needs_reconcile"
		} else if diagnostics.Recovery.Pending {
			diagnostics.TC.HealthStatus = "recovering"
		}
	}
	if !i.diagnostics.lastRecoveryAt.IsZero() {
		recoveryAt := i.diagnostics.lastRecoveryAt
		diagnostics.Recovery.LastRecoveryAt = &recoveryAt
	}
	if !i.diagnostics.nextRetryAt.IsZero() {
		nextRetryAt := i.diagnostics.nextRetryAt
		diagnostics.Recovery.NextRetryAt = &nextRetryAt
	}
	i.diagnostics.access.Unlock()
}

func (i *Inbound) sampleMaintenance(diagnostics *EBPFDiagnostics) {
	stats := i.flowMaintenance.Stats()
	diagnostics.TC.Assignment.Scanned = stats.Scanned
	diagnostics.TC.Assignment.Removed = stats.Removed
	diagnostics.TC.Assignment.Missing = stats.Missing
	diagnostics.TC.Assignment.Superseded = stats.Superseded
	diagnostics.TC.Assignment.InFlight = stats.InFlight
	diagnostics.TC.Assignment.Complete = stats.Complete
	diagnostics.TC.Assignment.Entries = uint64(stats.Usage.Entries)
	diagnostics.TC.Assignment.SampledPeak = uint64(stats.SampledPeak)
	diagnostics.TC.Assignment.UsageKnown = stats.UsageKnown
	diagnostics.TC.Assignment.FailureMap = stats.FailureMap
	diagnostics.TC.Assignment.Capacity = uint64(stats.Usage.Capacity)
	diagnostics.TC.Assignment.Pressure = stats.Pressure
	diagnostics.TC.Assignment.Runs = stats.Runs
	diagnostics.TC.Assignment.Partial = stats.Partial
	diagnostics.TC.Assignment.Failure = stats.Failure
	if at := stats.LastAt; !at.IsZero() {
		diagnostics.TC.Assignment.LastAt = &at
	}
	if at := stats.PartialAt; !at.IsZero() {
		diagnostics.TC.Assignment.PartialAt = &at
	}
	diagnostics.TC.Returns.Entries = uint64(stats.ReturnUsage.Entries)
	diagnostics.TC.Returns.SampledPeak = uint64(stats.ReturnSampledPeak)
	diagnostics.TC.Returns.Capacity = uint64(stats.ReturnUsage.Capacity)
	diagnostics.TC.Returns.Scanned = stats.ReturnScanned
	diagnostics.TC.Returns.Removed = stats.ReturnRemoved
	diagnostics.TC.Returns.UsageKnown = stats.ReturnUsageKnown
}

func (i *Inbound) samplePolicy(diagnostics *EBPFDiagnostics, runtime inboundRuntimeSnapshot, tcBackend *commonEBPF.TCBackend) {
	i.bypassRuleSetAccess.Lock()
	localState := scopedBypassRuleSetDiagnostics{
		Consistent:            !i.localBypassRules.inconsistent,
		Pending:               i.localBypassRules.needsRetry,
		PolicyVersion:         i.localBypassRules.policyVersion,
		ExpectedPolicyVersion: i.localBypassRules.expectedVersion,
		RetryCount:            i.localBypassRules.retryCount,
		BackendState:          make(map[string]BypassRuleSetBackendState, 2),
	}
	if i.localSocketAssignEnabled() && tcBackend != nil {
		localState.BackendState["TC"] = BypassRuleSetBackendState{Version: i.localBypassRules.tc.version, Known: i.localBypassRules.tc.known}
	}
	if runtime.cgroupBackend != nil {
		localState.BackendState["cgroup"] = BypassRuleSetBackendState{Version: i.localBypassRules.cgroup.version, Known: i.localBypassRules.cgroup.known}
	}
	sharedState := scopedBypassRuleSetDiagnostics{
		Consistent:            !i.sharedBypassRules.inconsistent,
		Pending:               i.sharedBypassRules.needsRetry,
		PolicyVersion:         i.sharedBypassRules.policyVersion,
		ExpectedPolicyVersion: i.sharedBypassRules.expectedVersion,
		RetryCount:            i.sharedBypassRules.retryCount,
		BackendState:          make(map[string]BypassRuleSetBackendState, 2),
	}
	if shared := runtime.sharedRewrite; shared != nil && shared.sharedBackendInstance() != nil {
		sharedState.BackendState["packet_rewrite"] = BypassRuleSetBackendState{Version: i.sharedBypassRules.shared.version, Known: i.sharedBypassRules.shared.known}
	}
	if i.sharedSocketAssignEnabled() && tcBackend != nil {
		sharedState.BackendState["TC"] = BypassRuleSetBackendState{Version: i.sharedBypassRules.tc.version, Known: i.sharedBypassRules.tc.known}
	}
	diagnostics.Local.BypassRuleSet = localState
	diagnostics.Shared.BypassRuleSet = sharedState
	diagnostics.Policy.Epoch = EBPFPolicyEpochDiagnostics{
		LocalConfirmed:  localState.PolicyVersion,
		LocalExpected:   localState.ExpectedPolicyVersion,
		SharedConfirmed: sharedState.PolicyVersion,
		SharedExpected:  sharedState.ExpectedPolicyVersion,
		Converged: localState.Consistent && sharedState.Consistent &&
			!localState.Pending && !sharedState.Pending &&
			localState.PolicyVersion == localState.ExpectedPolicyVersion &&
			sharedState.PolicyVersion == sharedState.ExpectedPolicyVersion,
	}
	i.bypassRuleSetAccess.Unlock()
}

func (i *Inbound) sampleUDP(diagnostics *EBPFDiagnostics, runtime inboundRuntimeSnapshot) {
	diagnostics.UDP.SessionCount = i.udpClientTable.count()
	diagnostics.UDP.Receive = append(diagnostics.UDP.Receive, i.listeners.udpReadDiagnostics("cgroup")...)
	diagnostics.UDP.Receive = append(diagnostics.UDP.Receive, i.tcListeners.udpReadDiagnostics("socket_assign")...)
	addUDPNATDiagnostics(&diagnostics.UDP.NAT, i.udpNat.diagnostics())
	if shared := runtime.sharedRewrite; shared != nil {
		diagnostics.UDP.SessionCount += shared.sharedUDPClientTable.count()
		diagnostics.UDP.Receive = append(diagnostics.UDP.Receive, shared.listeners.udpReadDiagnostics("packet_rewrite")...)
		addUDPNATDiagnostics(&diagnostics.UDP.NAT, shared.udpNat.diagnostics())
	}
	diagnostics.UDP.ReplySockets = i.udpReplySockets.snapshot()
}

func (i *Inbound) sampleCgroupCounters(diagnostics *EBPFDiagnostics, runtime inboundRuntimeSnapshot) {
	if backend := runtime.cgroupBackend; backend != nil {
		sampleError := sampleCgroupReleaseLoss(diagnostics, backend.UDPReleaseNotificationDrops)
		if scheduler := i.cgroupRecovery(); scheduler != nil {
			state := scheduler.Diagnostics()
			diagnostics.Recovery.CgroupReclaim = &adapter.EBPFCgroupReclaimDiagnostics{
				Scans: state.ReleasedSocketScans, ScannedEntries: state.ReleasedSocketEntriesScanned,
				CandidateDuplicates: state.ReleasedSocketDuplicates, ReclaimedSockets: state.ReleasedSocketsReclaimed,
				SkippedScans: state.ReleasedSocketScanSkips, LastSkipReason: state.ReleasedSocketSkipReason,
				Failures: state.ReleasedSocketScanFailures, Pressure: state.ReleasedSocketPressure,
				PressureActivations: state.ReleasedSocketPressures,
				NamespaceChecks:     state.LivenessNamespaceChecks, SocketDumps: state.LivenessDumps,
				DumpCookies: state.LivenessCookies, NamespaceTimeNS: state.LivenessNamespaceTimeNS,
				DumpTimeNS: state.LivenessDumpTimeNS, Backend: state.ReclaimBackend,
				FallbackReason: state.DestroyFallbackReason, ReconcileIntervalNS: state.ReconcileIntervalNS,
				DestroyEvents: state.DestroyEvents, DestroyReclaimed: state.DestroyReclaimed,
				DestroyLossIncidents: state.DestroyLossIncidents, DestroyQueueOverflows: state.DestroyQueueOverflows,
				DestroyReaderFailures: state.DestroyReaderFailures,
			}
			diagnostics.Recovery.CgroupDeadlineOverflows = state.DeadlineOverflows
			diagnostics.Recovery.CgroupReaderFailures = state.ReaderFailures
			diagnostics.Recovery.CgroupSweeps = state.Sweeps
			diagnostics.Recovery.CgroupPartialSweeps = state.PartialSweeps
			diagnostics.Recovery.CgroupSweepFailures = state.SweepFailures
		}
		readStat := func(stat commonEBPF.CgroupUDPStat) uint64 {
			value, err := backend.UDPReleaseStat(stat)
			if err != nil {
				sampleError = errors.Join(sampleError, err)
				return 0
			}
			return value
		}
		diagnostics.UDP.NAT.RedirectAdmissionFailures = readStat(commonEBPF.CgroupUDPStatTCPRedirectFailure) + readStat(commonEBPF.CgroupUDPStatUDPRedirectFailure)
		diagnostics.UDP.NAT.UDPTokenAdmissionFailures = readStat(commonEBPF.CgroupUDPStatUDPTokenFailure)
		diagnostics.UDP.NAT.UDPTokenReverseFailures = readStat(commonEBPF.CgroupUDPStatUDPTokenReverseFailure)
		diagnostics.UDP.NAT.UDPPeerAdmissionFailures = readStat(commonEBPF.CgroupUDPStatUDPPeerFailure)
		diagnostics.UDP.NAT.TCPPeerAdmissionFailures = readStat(commonEBPF.CgroupUDPStatTCPPeerFailure)
		diagnostics.UDP.NAT.UDPRecoveryAdmissionFailures = readStat(commonEBPF.CgroupUDPStatUDPRecoveryFailure)
		i.recordCounterSample(diagnostics, "cgroup", backend, sampleError)
	}
}

func (i *Inbound) sampleBackendCounters(diagnostics *EBPFDiagnostics, runtime inboundRuntimeSnapshot, tcBackend *commonEBPF.TCBackend) {
	diagnostics.Counters = i.counters.snapshot()
	var sharedRewriteBackend *commonEBPF.SharedPacketRewriteBackend
	if shared := runtime.sharedRewrite; shared != nil {
		sharedRewriteBackend = shared.sharedBackendInstance()
	}
	if sharedRewriteBackend != nil {
		appendBackendSelections(diagnostics.Selections, "shared_rewrite.", sharedRewriteBackend.Selections())
		var sampleError error
		if failures, err := sharedRewriteBackend.TokenReservationFailures(); err == nil {
			diagnostics.Counters.TokenReservationFailures = failures
		} else {
			sampleError = errors.Join(sampleError, err)
		}
		if failures, err := sharedRewriteBackend.RewriteFailures(); err == nil {
			diagnostics.Counters.RewriteFailures = failures
		} else {
			sampleError = errors.Join(sampleError, err)
		}
		if passes, err := sharedRewriteBackend.IngressFragmentPasses(); err == nil {
			diagnostics.Counters.SharedIngressFragmentPasses = passes
		} else {
			sampleError = errors.Join(sampleError, err)
		}
		if passes, err := sharedRewriteBackend.EgressFragmentPasses(); err == nil {
			diagnostics.Counters.SharedEgressFragmentPasses = passes
		} else {
			sampleError = errors.Join(sampleError, err)
		}
		i.recordCounterSample(diagnostics, "shared_rewrite", sharedRewriteBackend, sampleError)
	}
	// fakeip_icmp can be hosted independently by the TC backend (local TC,
	// shared socket_assign) and by the shared packet-rewrite backend at the
	// same time -- each loads its own copy of the object -- so their counts
	// are summed rather than one overwriting the other.
	if (tcBackend != nil && tcBackend.ICMPEchoReplyEnabled()) ||
		(sharedRewriteBackend != nil && sharedRewriteBackend.ICMPEchoReplyEnabled()) {
		owners := struct {
			tc     *commonEBPF.TCBackend
			shared *commonEBPF.SharedPacketRewriteBackend
		}{tcBackend, sharedRewriteBackend}
		i.recordCounterSample(diagnostics, "fakeip_icmp", owners, addFakeIPICMPCounters(&diagnostics.Counters, owners.tc, owners.shared))
	}
	if tcBackend != nil {
		stats, err := tcBackend.Stats()
		i.recordCounterSample(diagnostics, "tc", tcBackend, err)
		if err == nil {
			diagnostics.Counters.TCSocketLookupFailures = stats.SocketLookupFailures
			diagnostics.Counters.TCSKAssignFailures = stats.SKAssignFailures
			diagnostics.Counters.TCAssignmentUpdateFailures = stats.AssignmentUpdateFailures
			diagnostics.Counters.TCReturnUpdateFailures = stats.ReturnUpdateFailures
			diagnostics.Counters.TCReturnConflicts = stats.ReturnConflicts
			diagnostics.Counters.TCReturnLookupFailures = stats.ReturnLookupFailures
			diagnostics.Counters.TCReturnFlowMissing = stats.ReturnFlowMissing
			diagnostics.Counters.TCReturnGenerationMismatch = stats.ReturnGenerationMismatch
			diagnostics.Counters.TCReturnFragmentMissing = stats.ReturnFragmentMissing
			diagnostics.Counters.TCReturnFragmentExpired = stats.ReturnFragmentExpired
			diagnostics.Counters.TCLocalFragmentPasses = stats.LocalFragmentPasses
			diagnostics.Counters.TCSharedFragmentPasses = stats.SharedFragmentPasses
		}
	}
}

func (i *Inbound) sampleProcessCounters(diagnostics *EBPFDiagnostics) {
	if tracker, ok := i.processTracker.(interface {
		Stats() (commonEBPF.ProcessTrackerStats, error)
	}); ok {
		stats, err := tracker.Stats()
		i.recordCounterSample(diagnostics, "process", tracker, err)
		if err == nil {
			diagnostics.Counters.ProcessOwnerUpdateFailures = stats.OwnerUpdateFailures
			diagnostics.Counters.ProcessMetadataUpdateFailures = stats.MetadataUpdateFailures
		}
	}
}
