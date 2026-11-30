package adapter

import (
	"context"
	"time"
)

// EBPFDiagnosticsSchemaVersion versions the complete GetEBPFDiagnostics
// response. It remains available even when no eBPF inbound is running.
const EBPFDiagnosticsSchemaVersion = 29

// EBPFDiagnosticsProvider exposes a running inbound's eBPF state to the
// sing-box API without coupling the API service to the optional eBPF package.
type EBPFDiagnosticsProvider interface {
	EBPFDiagnostics() EBPFRuntimeDiagnostics
	EBPFKernelRuntime(context.Context) EBPFKernelRuntimeDiagnostics
}

type EBPFKernelRuntimeDiagnostics struct {
	ObservedAt    time.Time
	Programs      []EBPFProgramDiagnostics
	ProgramsError string
	MapOccupancy  EBPFMapOccupancyDiagnostics
}

type EBPFProgramDiagnostics struct {
	ID       uint32
	Name     string
	Type     string
	MapCount int
	MapIDs   []uint32
}

type EBPFMapOccupancyDiagnostics struct {
	Status string
	Maps   []EBPFMapDiagnostics
	Error  string
}

type EBPFMapDiagnostics struct {
	ID                uint32
	Name              string
	Category          string
	Type              string
	MaxEntries        uint32
	KeySize           uint32
	ValueSize         uint32
	Flags             uint32
	Entries           uint32
	Supported         bool
	Error             string
	Pressure          string
	OccupancyMode     string
	EvictionMode      string
	AdmissionCritical bool
	AllocationMode    string
	OccupancyReason   string
	EntryBreakdown    []EBPFMapEntryCount
}

type EBPFMapEntryCount struct {
	Kind    string
	Entries uint32
}

type EBPFSelfBypassFallbackAttempt struct {
	Candidate string `json:"candidate"`
	Stage     string `json:"stage"`
	Reason    string `json:"reason"`
	Detail    string `json:"detail,omitempty"`
}

type EBPFRuntimeDiagnostics struct {
	InstanceID     string
	CounterSamples []EBPFCounterSample
	SchemaVersion  int
	ObservedAt     time.Time
	Tag            string
	State          string

	LocalEnabled                    bool
	LocalDataPlane                  string
	LocalCgroupAttachMode           string
	LocalSelfBypassDecision         string
	LocalSelfBypassProducer         string
	LocalSelfBypassVisibility       string
	LocalSelfBypassCleanup          string
	LocalSelfBypassReclaim          string
	LocalSelfBypassAttachment       string
	LocalSelfBypassFallbackReason   string
	LocalSelfBypassReclaimAttempts  uint64
	LocalSelfBypassReclaimedSockets uint64
	LocalSelfBypassReclaimFailures  uint64
	LocalSelfBypassReclaimLastAt    *time.Time
	LocalSelfBypassStorageFailures  uint64
	LocalSelfBypassCookieFallbacks  uint64
	LocalUDPCleanupMode             string
	LocalUDPUserspaceCleanupMode    string
	LocalUDPStorageMode             string
	LocalUDPTimeMode                string
	LocalUDPState                   string
	LocalUDPRecoveryMode            string
	LocalUDPMapPressure             string
	LocalUDPNetworkGeneration       uint32
	LocalUDPReleaseObserver         bool
	LocalUDPReleaseFallbackReason   string
	LocalUDPReleaseProgram          string
	SharedEnabled                   bool
	SharedDataPlane                 string
	FakeIPICMPReply                 bool
	TCBackendMode                   string
	TCListenerLookupMode            string
	TCAttachmentMode                string
	TCDeliveryInterface             string
	TCNetworkNamespace              string
	TCDeliveryInterfaceIndex        int
	TCRoutingMark                   uint32
	TCRoutingTable                  int
	TCRoutingPriority               int
	TCRoutingSlot                   int
	TCAttachmentCount               int
	TCRetiredAttachmentCount        int
	TCRetiredDeliveryCount          int
	TCRequiresRebuild               bool
	TCHealthStatus                  string
	TCLastHealthCheckAt             *time.Time
	TCLastReconcileAt               *time.Time
	TCNetworkGeneration             uint64
	TCReturnSweepEntries            uint64
	TCAssignmentSampledPeak         uint64
	TCReturnSampledPeak             uint64
	TCReturnSweepCapacity           uint64
	TCReturnSweepScanned            uint64
	TCReturnSweepRemoved            uint64
	TCAssignmentSweepUsageKnown     bool
	TCReturnSweepUsageKnown         bool
	TCAssignmentSweepFailureMap     string
	TCAssignmentSweepScanned        uint64
	TCAssignmentSweepRemoved        uint64
	TCAssignmentSweepMissing        uint64
	TCAssignmentSweepSuperseded     uint64
	TCAssignmentSweepInFlight       uint64
	TCAssignmentSweepComplete       bool
	TCAssignmentSweepEntries        uint64
	TCAssignmentSweepCapacity       uint64
	TCAssignmentSweepPressure       bool
	TCAssignmentSweepRuns           uint64
	TCAssignmentSweepPartial        uint64
	TCAssignmentSweepFailure        string
	TCAssignmentSweepLastAt         *time.Time
	TCAssignmentSweepPartialAt      *time.Time
	CgroupRecoveryRingbufDrops      uint64
	CgroupRecoveryQueueOverflows    uint64
	CgroupRecoveryQueueOverflowAt   *time.Time
	WaitingRoles                    []string
	WaitingInterfaces               []string

	LocalSelfBypassFallbackAttempts []EBPFSelfBypassFallbackAttempt

	Attachments []EBPFAttachmentDiagnostics

	LastError             string
	CurrentIssue          string
	LastErrorAt           *time.Time
	LastRecoveryAt        *time.Time
	RecoveryPending       bool
	RecoveryUnrecoverable bool
	NextRetryAt           *time.Time

	LocalBypassRuleSet  EBPFBypassRuleSetDiagnostics
	SharedBypassRuleSet EBPFBypassRuleSetDiagnostics
	PolicyEpoch         EBPFPolicyEpochDiagnostics

	UDPSessionCount int
	UDPNAT          EBPFUDPNATDiagnostics
	UDPReplySockets EBPFUDPReplySocketDiagnostics
	Counters        EBPFCounters
}

// EBPFCounterSample qualifies one group of kernel-backed counters. Failed
// reads are unavailable observations, not evidence of zero activity.
type EBPFCounterSample struct {
	InstanceID string    `json:"instance_id"`
	Source     string    `json:"source"`
	Available  bool      `json:"available"`
	ObservedAt time.Time `json:"observed_at"`
	Error      string    `json:"error,omitempty"`
}

// EBPFPolicyEpochDiagnostics describes convergence of the independently
// applied local and shared policy generations. Confirmed is the generation
// known to be applied by every backend in that scope; Expected is the most
// recent generation an update attempted to converge to.
type EBPFPolicyEpochDiagnostics struct {
	LocalConfirmed  uint64 `json:"local_confirmed"`
	LocalExpected   uint64 `json:"local_expected"`
	SharedConfirmed uint64 `json:"shared_confirmed"`
	SharedExpected  uint64 `json:"shared_expected"`
	Converged       bool   `json:"converged"`
}

type EBPFBypassRuleSetDiagnostics struct {
	Consistent            bool
	Pending               bool
	PolicyVersion         uint64
	ExpectedPolicyVersion uint64
	RetryCount            uint64
	BackendState          map[string]EBPFBypassRuleSetBackendState
}

type EBPFUDPNATDiagnostics struct {
	ActiveSessions                 int    `json:"active_sessions"`
	CreatedSessions                uint64 `json:"created_sessions"`
	CapacityEvictions              uint64 `json:"capacity_evictions"`
	QueueDrops                     uint64 `json:"queue_drops"`
	SocketReleaseEvents            uint64 `json:"socket_release_events"`
	SocketReleaseMatched           uint64 `json:"socket_release_matched"`
	PendingReleaseCapacityRejected uint64 `json:"pending_release_capacity_rejected"`
	RedirectAdmissionFailures      uint64 `json:"redirect_admission_failures,omitempty"`
	UDPTokenAdmissionFailures      uint64 `json:"udp_token_admission_failures,omitempty"`
	UDPTokenReverseFailures        uint64 `json:"udp_token_reverse_failures,omitempty"`
	UDPPeerAdmissionFailures       uint64 `json:"udp_peer_admission_failures,omitempty"`
	TCPPeerAdmissionFailures       uint64 `json:"tcp_peer_admission_failures,omitempty"`
	UDPRecoveryAdmissionFailures   uint64 `json:"udp_recovery_admission_failures,omitempty"`
}

type EBPFAttachmentDiagnostics struct {
	InterfaceName  string `json:"interface_name"`
	InterfaceIndex int    `json:"interface_index,omitempty"`
	Role           string `json:"role"`
	Framing        string `json:"framing"`
	Mechanism      string `json:"mechanism"`
	ICMPEchoReply  bool   `json:"icmp_echo_reply"`
	Slot           int    `json:"slot"`
}

type EBPFBypassRuleSetBackendState struct {
	Version uint64 `json:"version"`
	Known   bool   `json:"known"`
}

type EBPFUDPReplySocketDiagnostics struct {
	Count            int64 `json:"count"`
	Peak             int64 `json:"peak"`
	Evicted          int64 `json:"evicted"`
	CapacityRejected int64 `json:"capacity_rejected"`
}

type EBPFCounters struct {
	AssignmentLookupFailures      uint64 `json:"assignment_lookup_failures"`
	TCSocketLookupFailures        uint64 `json:"tc_socket_lookup_failures"`
	TCSKAssignFailures            uint64 `json:"tc_sk_assign_failures"`
	TCAssignmentUpdateFailures    uint64 `json:"tc_assignment_update_failures"`
	TCReturnUpdateFailures        uint64 `json:"tc_return_update_failures"`
	TCReturnConflicts             uint64 `json:"tc_return_conflicts"`
	TCReturnLookupFailures        uint64 `json:"tc_return_lookup_failures"`
	TCReturnFlowMissing           uint64 `json:"tc_return_flow_missing"`
	TCReturnGenerationMismatch    uint64 `json:"tc_return_generation_mismatch"`
	TCReturnFragmentMissing       uint64 `json:"tc_return_fragment_missing"`
	TCReturnFragmentExpired       uint64 `json:"tc_return_fragment_expired"`
	ProcessOwnerUpdateFailures    uint64 `json:"process_owner_update_failures"`
	ProcessMetadataUpdateFailures uint64 `json:"process_metadata_update_failures"`
	TCLocalFragmentPasses         uint64 `json:"tc_local_fragment_passes"`
	TCSharedFragmentPasses        uint64 `json:"tc_shared_fragment_passes"`
	TokenReservationFailures      uint64 `json:"token_reservation_failures"`
	RewriteFailures               uint64 `json:"rewrite_failures"`
	SharedIngressFragmentPasses   uint64 `json:"shared_ingress_fragment_passes"`
	SharedEgressFragmentPasses    uint64 `json:"shared_egress_fragment_passes"`
	SharedReconcileFailures       uint64 `json:"shared_reconcile_failures"`
	RecoveryAttempts              uint64 `json:"recovery_attempts"`
	RecoverySuccesses             uint64 `json:"recovery_successes"`
	RecoveryFailures              uint64 `json:"recovery_failures"`
	FakeIPICMPReplies             uint64 `json:"fakeip_icmp_replies"`
	FakeIPICMPPassThrough         uint64 `json:"fakeip_icmp_pass_through"`
	FakeIPICMPRewriteFailureDrops uint64 `json:"fakeip_icmp_rewrite_failure_drops"`
}
