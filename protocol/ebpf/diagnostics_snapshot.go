//go:build with_ebpf && (linux || android)

package ebpf

import (
	"crypto/rand"
	"errors"
	"time"

	"github.com/sagernet/sing-box/adapter"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
)

// inboundRuntimeSnapshot captures resource owners while the inbound lifecycle
// lock is held. Ordinary diagnostics retain this lock until sampling ends.
// Only the separate kernel inventory enumerates IDs outside the lock.
type inboundRuntimeSnapshot struct {
	selfBypass        *commonEBPF.SelfBypass
	cgroupBackend     *commonEBPF.CgroupBackend
	tcDataPlane       tcRuntime
	sharedRewrite     *sharedRewrite
	networkGeneration uint64
}

func (i *Inbound) runtimeSnapshotLocked() inboundRuntimeSnapshot {
	return inboundRuntimeSnapshot{
		selfBypass:        i.selfBypass,
		cgroupBackend:     i.cgroupBackendInstance(),
		tcDataPlane:       i.tcDataPlaneInstance(),
		sharedRewrite:     i.sharedRewriteInstance(),
		networkGeneration: i.currentNetworkGeneration(),
	}
}

func (s inboundRuntimeSnapshot) tcBackend() *commonEBPF.TCBackend {
	if s.tcDataPlane == nil {
		return nil
	}
	return s.tcDataPlane.Backend()
}

func (i *Inbound) Diagnostics() EBPFDiagnostics {
	i.lifecycleAccess.Lock()
	defer i.lifecycleAccess.Unlock()
	return i.diagnosticsLocked()
}

// diagnosticsLocked builds a snapshot while the caller owns lifecycleAccess.
// Keeping this separate lets startup emit its summary without recursively
// acquiring the lifecycle lock it already holds.
func (i *Inbound) diagnosticsLocked() EBPFDiagnostics {
	if i.diagnosticsInstanceID == "" {
		i.diagnosticsInstanceID = rand.Text()
	}
	// Keep runtime owners alive while their kernel-backed diagnostics are read.
	runtime := i.runtimeSnapshotLocked()
	tcBackend := runtime.tcBackend()
	diagnostics := EBPFDiagnostics{
		Selections:      make(map[string]adapter.EBPFBackendSelection),
		InstanceID:      i.diagnosticsInstanceID,
		SchemaVersion:   adapter.EBPFDiagnosticsSchemaVersion,
		ObservedAt:      time.Now(),
		Tag:             i.Tag(),
		Local:           adapter.EBPFPathDiagnostics{Enabled: i.dataPlanes.localEnabled()},
		Shared:          adapter.EBPFPathDiagnostics{Enabled: i.dataPlanes.sharedEnabled()},
		FakeIPICMPReply: i.fakeIPICMPReply,
	}
	i.sampleLocal(&diagnostics, runtime)
	i.sampleAttachments(&diagnostics, runtime)
	i.sampleWarnings(&diagnostics, runtime)
	i.sampleRecovery(&diagnostics, runtime)
	i.sampleMaintenance(&diagnostics)
	i.samplePolicy(&diagnostics, runtime, tcBackend)
	i.sampleUDP(&diagnostics, runtime)
	i.sampleCgroupCounters(&diagnostics, runtime)
	i.sampleBackendCounters(&diagnostics, runtime, tcBackend)
	i.sampleProcessCounters(&diagnostics)
	diagnostics.State = deriveDiagnosticsState(diagnostics)
	diagnostics.Recovery.CurrentIssue = deriveCurrentIssue(diagnostics)
	return diagnostics
}

func appendAttachmentDiagnostics(target []EBPFAttachmentDiagnostics, attachments []commonEBPF.AttachmentInfo) []EBPFAttachmentDiagnostics {
	for _, attachment := range attachments {
		selections := make(map[string]adapter.EBPFBackendSelection, len(attachment.Selections))
		appendBackendSelections(selections, "", attachment.Selections)
		target = append(target, EBPFAttachmentDiagnostics{
			Selections:     selections,
			InterfaceName:  attachment.InterfaceName,
			InterfaceIndex: attachment.InterfaceIndex,
			Role:           attachment.Role,
			Framing:        attachment.Framing,
			Mechanism:      attachment.Mechanism,
			ICMPEchoReply:  attachment.ICMPEchoReply,
			Slot:           attachment.Slot,
		})
	}
	return target
}

func appendBackendSelections(target map[string]adapter.EBPFBackendSelection, prefix string, states commonEBPF.BackendSelections) {
	for name, state := range states {
		attempts := make([]adapter.EBPFSelfBypassFallbackAttempt, len(state.FallbackAttempts))
		for n, attempt := range state.FallbackAttempts {
			attempts[n] = adapter.EBPFSelfBypassFallbackAttempt(attempt)
		}
		target[prefix+name] = adapter.EBPFBackendSelection{
			Requested: state.Requested, Probed: state.Probed, Verified: state.Verified,
			Selected: state.Selected, Stage: state.Stage, FallbackReason: state.FallbackReason,
			FallbackAttempts: attempts,
		}
	}
}

type counterSourceIdentity struct {
	owner      any // Comparable runtime-owner pointers, or a tuple of those pointers.
	instanceID string
}

// Called under lifecycleAccess. Interface reconciliation may replace a source
// and reset its counter maps without replacing the inbound itself.
func (i *Inbound) recordCounterSample(d *EBPFDiagnostics, source string, owner any, err error) {
	if i.diagnosticsCounterSources == nil {
		i.diagnosticsCounterSources = make(map[string]counterSourceIdentity)
	}
	identity := i.diagnosticsCounterSources[source]
	if identity.owner != owner {
		identity = counterSourceIdentity{owner: owner, instanceID: rand.Text()}
		i.diagnosticsCounterSources[source] = identity
	}
	sample := adapter.EBPFCounterSample{InstanceID: identity.instanceID, Source: source, Available: err == nil, ObservedAt: time.Now()}
	if err != nil {
		sample.Error = err.Error()
	}
	d.CounterSamples = append(d.CounterSamples, sample)
}

func deriveCurrentIssue(d EBPFDiagnostics) string {
	switch {
	case d.Recovery.Unrecoverable:
		return "backend_rebuild_required"
	case !d.Local.BypassRuleSet.Consistent || !d.Shared.BypassRuleSet.Consistent:
		return "policy_inconsistent"
	case d.State == EBPFDiagnosticsStateNeedsAttention:
		return "data_plane_unavailable"
	case d.TC.RequiresRebuild || d.TC.HealthStatus == "degraded":
		return "tc_attachment_degraded"
	case d.Recovery.Pending:
		return "recovery_pending"
	case d.Local.BypassRuleSet.Pending || d.Shared.BypassRuleSet.Pending || !d.Policy.Epoch.Converged:
		return "policy_pending"
	case d.UDP.State == "recovery_degraded":
		return "udp_recovery_degraded"
	case d.TC.Assignment.Failure != "":
		return "tc_maintenance_failed"
	case d.TC.Assignment.Pressure || d.UDP.State == "map_pressure":
		return "map_pressure"
	default:
		return ""
	}
}

func (i *Inbound) waitingAttachmentDiagnostics(attachments []EBPFAttachmentDiagnostics) ([]string, []string) {
	roles := make([]string, 0, 2)
	interfaces := make([]string, 0, 2)
	add := func(role, interfaceName string) {
		roleKnown := false
		for _, existing := range roles {
			if existing == role {
				roleKnown = true
				break
			}
		}
		if !roleKnown {
			roles = append(roles, role)
		}
		if interfaceName != "" {
			for _, existing := range interfaces {
				if existing == interfaceName {
					return
				}
			}
			interfaces = append(interfaces, interfaceName)
		}
	}
	if i.localSocketAssignEnabled() && !attachmentHasRole(attachments, "local") {
		defaultInterface := i.monitoredDefaultInterfaceName()
		if defaultInterface == "" {
			defaultInterface = "default"
		}
		add("local", defaultInterface)
	}
	if i.dataPlanes.sharedEnabled() && !attachmentHasRole(attachments, "shared") {
		configured := activeSharedInterfaces(i.sharedOptions.Interface, i.monitoredDefaultInterfaceName(), i.sharedOptions.AllowDefaultUpstreamInterface)
		if len(configured) == 0 {
			add("shared", "configured interface")
		} else {
			for _, interfaceName := range configured {
				if !attachmentHasInterface(attachments, interfaceName, "shared") {
					add("shared", interfaceName)
				}
			}
		}
	}
	return roles, interfaces
}

func attachmentHasInterface(attachments []EBPFAttachmentDiagnostics, interfaceName, role string) bool {
	for _, attachment := range attachments {
		if attachment.InterfaceName == interfaceName && (attachment.Role == role || attachment.Role == "local+shared") {
			return true
		}
	}
	return false
}

type fakeIPICMPCounterSource interface {
	ICMPEchoReplyEnabled() bool
	ICMPEchoReplyCount() (uint64, error)
	ICMPEchoPassThroughCount() (uint64, error)
	ICMPEchoRewriteFailureCount() (uint64, error)
}

func addFakeIPICMPCounters(counters *EBPFCounters, sources ...fakeIPICMPCounterSource) error {
	var sampleError error
	for _, source := range sources {
		if source == nil || !source.ICMPEchoReplyEnabled() {
			continue
		}
		replies, replyErr := source.ICMPEchoReplyCount()
		passThrough, passErr := source.ICMPEchoPassThroughCount()
		rewriteFailures, rewriteErr := source.ICMPEchoRewriteFailureCount()
		sampleError = errors.Join(sampleError, replyErr, passErr, rewriteErr)
		counters.FakeIPICMPReplies += replies
		counters.FakeIPICMPPassThrough += passThrough
		counters.FakeIPICMPRewriteFailureDrops += rewriteFailures
	}
	return sampleError
}

// deriveDiagnosticsState computes EBPFDiagnostics.State from the rest of the
// struct.
func deriveDiagnosticsState(d EBPFDiagnostics) string {
	// Checked first, ahead of waiting_for_interface: an unrecoverable
	// component or an inconsistent bypass_rule_set both mean an operator
	// has to act, regardless of whether every configured data plane
	// happens to also have an attachment recorded right now. Reporting
	// waiting_for_interface here (as an attachment lingering in
	// EBPFDiagnostics.Attachments from before the backend gave up on it
	// would otherwise let through) would suggest the fix is "wait", when it
	// is not.
	if d.Recovery.Unrecoverable || !d.Local.BypassRuleSet.Consistent || !d.Shared.BypassRuleSet.Consistent {
		return EBPFDiagnosticsStateNeedsAttention
	}
	if d.Local.Enabled && d.Local.DataPlane == "cgroup" && d.Local.CgroupAttachMode == "" {
		return EBPFDiagnosticsStateNeedsAttention
	}
	if d.Local.Enabled && d.Local.DataPlane != "cgroup" && !attachmentHasRole(d.Attachments, "local") {
		return EBPFDiagnosticsStateWaitingForInterface
	}
	if d.Shared.Enabled && !attachmentHasRole(d.Attachments, "shared") {
		return EBPFDiagnosticsStateWaitingForInterface
	}
	if d.Recovery.Pending || d.Local.BypassRuleSet.Pending || d.Shared.BypassRuleSet.Pending {
		return EBPFDiagnosticsStateRecovering
	}
	return EBPFDiagnosticsStateNormal
}

func attachmentHasRole(attachments []EBPFAttachmentDiagnostics, role string) bool {
	for _, attachment := range attachments {
		if attachment.Role == role || attachment.Role == "local+shared" {
			return true
		}
	}
	return false
}

// Read at observation time. The recovery watchdog can span an entire
// measurement window and must maintain its own baseline for scheduling.
func sampleCgroupReleaseLoss(d *EBPFDiagnostics, read func() (uint64, error)) error {
	if !d.UDP.ReleaseObserver {
		return nil
	}
	drops, err := read()
	d.Recovery.CgroupRingbufDropsKnown = err == nil
	d.Recovery.CgroupRingbufDrops = drops
	return err
}
