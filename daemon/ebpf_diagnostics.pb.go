package daemon

import (
	reflect "reflect"
	sync "sync"
	unsafe "unsafe"

	protoreflect "google.golang.org/protobuf/reflect/protoreflect"
	protoimpl "google.golang.org/protobuf/runtime/protoimpl"
)

const (
	// Verify that this generated code is sufficiently up-to-date.
	_ = protoimpl.EnforceVersion(20 - protoimpl.MinVersion)
	// Verify that runtime/protoimpl is sufficiently up-to-date.
	_ = protoimpl.EnforceVersion(protoimpl.MaxVersion - 20)
)

type EBPFDiagnosticsRequest struct {
	state protoimpl.MessageState `protogen:"open.v1"`
	// Explicitly enumerate owned programs/maps. Ordinary status polling stays cheap.
	Deep          bool `protobuf:"varint,1,opt,name=deep,proto3" json:"deep,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *EBPFDiagnosticsRequest) Reset() {
	*x = EBPFDiagnosticsRequest{}
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[0]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *EBPFDiagnosticsRequest) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*EBPFDiagnosticsRequest) ProtoMessage() {}

func (x *EBPFDiagnosticsRequest) ProtoReflect() protoreflect.Message {
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[0]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

// Deprecated: Use EBPFDiagnosticsRequest.ProtoReflect.Descriptor instead.
func (*EBPFDiagnosticsRequest) Descriptor() ([]byte, []int) {
	return file_daemon_ebpf_diagnostics_proto_rawDescGZIP(), []int{0}
}

func (x *EBPFDiagnosticsRequest) GetDeep() bool {
	if x != nil {
		return x.Deep
	}
	return false
}

type EBPFDiagnosticsResponse struct {
	state         protoimpl.MessageState        `protogen:"open.v1"`
	Inbounds      []*EBPFInboundDiagnostics     `protobuf:"bytes,1,rep,name=inbounds,proto3" json:"inbounds,omitempty"`
	KernelRuntime *EBPFKernelRuntimeDiagnostics `protobuf:"bytes,2,opt,name=kernelRuntime,proto3" json:"kernelRuntime,omitempty"`
	SchemaVersion int32                         `protobuf:"varint,3,opt,name=schemaVersion,proto3" json:"schemaVersion,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *EBPFDiagnosticsResponse) Reset() {
	*x = EBPFDiagnosticsResponse{}
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[1]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *EBPFDiagnosticsResponse) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*EBPFDiagnosticsResponse) ProtoMessage() {}

func (x *EBPFDiagnosticsResponse) ProtoReflect() protoreflect.Message {
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[1]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

// Deprecated: Use EBPFDiagnosticsResponse.ProtoReflect.Descriptor instead.
func (*EBPFDiagnosticsResponse) Descriptor() ([]byte, []int) {
	return file_daemon_ebpf_diagnostics_proto_rawDescGZIP(), []int{1}
}

func (x *EBPFDiagnosticsResponse) GetInbounds() []*EBPFInboundDiagnostics {
	if x != nil {
		return x.Inbounds
	}
	return nil
}

func (x *EBPFDiagnosticsResponse) GetKernelRuntime() *EBPFKernelRuntimeDiagnostics {
	if x != nil {
		return x.KernelRuntime
	}
	return nil
}

func (x *EBPFDiagnosticsResponse) GetSchemaVersion() int32 {
	if x != nil {
		return x.SchemaVersion
	}
	return 0
}

type EBPFKernelRuntimeDiagnostics struct {
	state         protoimpl.MessageState       `protogen:"open.v1"`
	ObservedAt    int64                        `protobuf:"varint,1,opt,name=observedAt,proto3" json:"observedAt,omitempty"`
	Programs      []*EBPFProgramDiagnostics    `protobuf:"bytes,2,rep,name=programs,proto3" json:"programs,omitempty"`
	ProgramsError string                       `protobuf:"bytes,3,opt,name=programsError,proto3" json:"programsError,omitempty"`
	MapOccupancy  *EBPFMapOccupancyDiagnostics `protobuf:"bytes,4,opt,name=mapOccupancy,proto3" json:"mapOccupancy,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *EBPFKernelRuntimeDiagnostics) Reset() {
	*x = EBPFKernelRuntimeDiagnostics{}
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[2]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *EBPFKernelRuntimeDiagnostics) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*EBPFKernelRuntimeDiagnostics) ProtoMessage() {}

func (x *EBPFKernelRuntimeDiagnostics) ProtoReflect() protoreflect.Message {
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[2]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

// Deprecated: Use EBPFKernelRuntimeDiagnostics.ProtoReflect.Descriptor instead.
func (*EBPFKernelRuntimeDiagnostics) Descriptor() ([]byte, []int) {
	return file_daemon_ebpf_diagnostics_proto_rawDescGZIP(), []int{2}
}

func (x *EBPFKernelRuntimeDiagnostics) GetObservedAt() int64 {
	if x != nil {
		return x.ObservedAt
	}
	return 0
}

func (x *EBPFKernelRuntimeDiagnostics) GetPrograms() []*EBPFProgramDiagnostics {
	if x != nil {
		return x.Programs
	}
	return nil
}

func (x *EBPFKernelRuntimeDiagnostics) GetProgramsError() string {
	if x != nil {
		return x.ProgramsError
	}
	return ""
}

func (x *EBPFKernelRuntimeDiagnostics) GetMapOccupancy() *EBPFMapOccupancyDiagnostics {
	if x != nil {
		return x.MapOccupancy
	}
	return nil
}

type EBPFProgramDiagnostics struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Id            uint32                 `protobuf:"varint,1,opt,name=id,proto3" json:"id,omitempty"`
	Name          string                 `protobuf:"bytes,2,opt,name=name,proto3" json:"name,omitempty"`
	Type          string                 `protobuf:"bytes,3,opt,name=type,proto3" json:"type,omitempty"`
	MapCount      int32                  `protobuf:"varint,4,opt,name=mapCount,proto3" json:"mapCount,omitempty"`
	MapIDs        []uint32               `protobuf:"varint,5,rep,packed,name=mapIDs,proto3" json:"mapIDs,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *EBPFProgramDiagnostics) Reset() {
	*x = EBPFProgramDiagnostics{}
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[3]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *EBPFProgramDiagnostics) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*EBPFProgramDiagnostics) ProtoMessage() {}

func (x *EBPFProgramDiagnostics) ProtoReflect() protoreflect.Message {
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[3]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

// Deprecated: Use EBPFProgramDiagnostics.ProtoReflect.Descriptor instead.
func (*EBPFProgramDiagnostics) Descriptor() ([]byte, []int) {
	return file_daemon_ebpf_diagnostics_proto_rawDescGZIP(), []int{3}
}

func (x *EBPFProgramDiagnostics) GetId() uint32 {
	if x != nil {
		return x.Id
	}
	return 0
}

func (x *EBPFProgramDiagnostics) GetName() string {
	if x != nil {
		return x.Name
	}
	return ""
}

func (x *EBPFProgramDiagnostics) GetType() string {
	if x != nil {
		return x.Type
	}
	return ""
}

func (x *EBPFProgramDiagnostics) GetMapCount() int32 {
	if x != nil {
		return x.MapCount
	}
	return 0
}

func (x *EBPFProgramDiagnostics) GetMapIDs() []uint32 {
	if x != nil {
		return x.MapIDs
	}
	return nil
}

type EBPFMapOccupancyDiagnostics struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Status        string                 `protobuf:"bytes,1,opt,name=status,proto3" json:"status,omitempty"`
	Maps          []*EBPFMapDiagnostics  `protobuf:"bytes,2,rep,name=maps,proto3" json:"maps,omitempty"`
	Error         string                 `protobuf:"bytes,3,opt,name=error,proto3" json:"error,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *EBPFMapOccupancyDiagnostics) Reset() {
	*x = EBPFMapOccupancyDiagnostics{}
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[4]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *EBPFMapOccupancyDiagnostics) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*EBPFMapOccupancyDiagnostics) ProtoMessage() {}

func (x *EBPFMapOccupancyDiagnostics) ProtoReflect() protoreflect.Message {
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[4]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

// Deprecated: Use EBPFMapOccupancyDiagnostics.ProtoReflect.Descriptor instead.
func (*EBPFMapOccupancyDiagnostics) Descriptor() ([]byte, []int) {
	return file_daemon_ebpf_diagnostics_proto_rawDescGZIP(), []int{4}
}

func (x *EBPFMapOccupancyDiagnostics) GetStatus() string {
	if x != nil {
		return x.Status
	}
	return ""
}

func (x *EBPFMapOccupancyDiagnostics) GetMaps() []*EBPFMapDiagnostics {
	if x != nil {
		return x.Maps
	}
	return nil
}

func (x *EBPFMapOccupancyDiagnostics) GetError() string {
	if x != nil {
		return x.Error
	}
	return ""
}

type EBPFMapDiagnostics struct {
	state               protoimpl.MessageState `protogen:"open.v1"`
	Id                  uint32                 `protobuf:"varint,1,opt,name=id,proto3" json:"id,omitempty"`
	Name                string                 `protobuf:"bytes,2,opt,name=name,proto3" json:"name,omitempty"`
	Type                string                 `protobuf:"bytes,3,opt,name=type,proto3" json:"type,omitempty"`
	MaxEntries          uint32                 `protobuf:"varint,4,opt,name=maxEntries,proto3" json:"maxEntries,omitempty"`
	KeySize             uint32                 `protobuf:"varint,5,opt,name=keySize,proto3" json:"keySize,omitempty"`
	ValueSize           uint32                 `protobuf:"varint,6,opt,name=valueSize,proto3" json:"valueSize,omitempty"`
	Flags               uint32                 `protobuf:"varint,7,opt,name=flags,proto3" json:"flags,omitempty"`
	Entries             uint32                 `protobuf:"varint,8,opt,name=entries,proto3" json:"entries,omitempty"`
	Supported           bool                   `protobuf:"varint,9,opt,name=supported,proto3" json:"supported,omitempty"`
	Error               string                 `protobuf:"bytes,10,opt,name=error,proto3" json:"error,omitempty"`
	Pressure            string                 `protobuf:"bytes,11,opt,name=pressure,proto3" json:"pressure,omitempty"`
	Category            string                 `protobuf:"bytes,12,opt,name=category,proto3" json:"category,omitempty"`
	OccupancyMode       string                 `protobuf:"bytes,13,opt,name=occupancyMode,proto3" json:"occupancyMode,omitempty"`
	EvictionMode        string                 `protobuf:"bytes,14,opt,name=evictionMode,proto3" json:"evictionMode,omitempty"`
	AdmissionCritical   bool                   `protobuf:"varint,15,opt,name=admissionCritical,proto3" json:"admissionCritical,omitempty"`
	AllocationMode      string                 `protobuf:"bytes,16,opt,name=allocationMode,proto3" json:"allocationMode,omitempty"`
	OccupancyReason     string                 `protobuf:"bytes,17,opt,name=occupancyReason,proto3" json:"occupancyReason,omitempty"`
	EntryBreakdown      []*EBPFMapEntryCount   `protobuf:"bytes,18,rep,name=entryBreakdown,proto3" json:"entryBreakdown,omitempty"`
	Metadata            *EBPFMapSemantics      `protobuf:"bytes,19,opt,name=metadata,proto3" json:"metadata,omitempty"`
	ObservationFallback string                 `protobuf:"bytes,20,opt,name=observationFallback,proto3" json:"observationFallback,omitempty"`
	unknownFields       protoimpl.UnknownFields
	sizeCache           protoimpl.SizeCache
}

func (x *EBPFMapDiagnostics) Reset() {
	*x = EBPFMapDiagnostics{}
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[5]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *EBPFMapDiagnostics) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*EBPFMapDiagnostics) ProtoMessage() {}

func (x *EBPFMapDiagnostics) ProtoReflect() protoreflect.Message {
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[5]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

// Deprecated: Use EBPFMapDiagnostics.ProtoReflect.Descriptor instead.
func (*EBPFMapDiagnostics) Descriptor() ([]byte, []int) {
	return file_daemon_ebpf_diagnostics_proto_rawDescGZIP(), []int{5}
}

func (x *EBPFMapDiagnostics) GetId() uint32 {
	if x != nil {
		return x.Id
	}
	return 0
}

func (x *EBPFMapDiagnostics) GetName() string {
	if x != nil {
		return x.Name
	}
	return ""
}

func (x *EBPFMapDiagnostics) GetType() string {
	if x != nil {
		return x.Type
	}
	return ""
}

func (x *EBPFMapDiagnostics) GetMaxEntries() uint32 {
	if x != nil {
		return x.MaxEntries
	}
	return 0
}

func (x *EBPFMapDiagnostics) GetKeySize() uint32 {
	if x != nil {
		return x.KeySize
	}
	return 0
}

func (x *EBPFMapDiagnostics) GetValueSize() uint32 {
	if x != nil {
		return x.ValueSize
	}
	return 0
}

func (x *EBPFMapDiagnostics) GetFlags() uint32 {
	if x != nil {
		return x.Flags
	}
	return 0
}

func (x *EBPFMapDiagnostics) GetEntries() uint32 {
	if x != nil {
		return x.Entries
	}
	return 0
}

func (x *EBPFMapDiagnostics) GetSupported() bool {
	if x != nil {
		return x.Supported
	}
	return false
}

func (x *EBPFMapDiagnostics) GetError() string {
	if x != nil {
		return x.Error
	}
	return ""
}

func (x *EBPFMapDiagnostics) GetPressure() string {
	if x != nil {
		return x.Pressure
	}
	return ""
}

func (x *EBPFMapDiagnostics) GetCategory() string {
	if x != nil {
		return x.Category
	}
	return ""
}

func (x *EBPFMapDiagnostics) GetOccupancyMode() string {
	if x != nil {
		return x.OccupancyMode
	}
	return ""
}

func (x *EBPFMapDiagnostics) GetEvictionMode() string {
	if x != nil {
		return x.EvictionMode
	}
	return ""
}

func (x *EBPFMapDiagnostics) GetAdmissionCritical() bool {
	if x != nil {
		return x.AdmissionCritical
	}
	return false
}

func (x *EBPFMapDiagnostics) GetAllocationMode() string {
	if x != nil {
		return x.AllocationMode
	}
	return ""
}

func (x *EBPFMapDiagnostics) GetOccupancyReason() string {
	if x != nil {
		return x.OccupancyReason
	}
	return ""
}

func (x *EBPFMapDiagnostics) GetEntryBreakdown() []*EBPFMapEntryCount {
	if x != nil {
		return x.EntryBreakdown
	}
	return nil
}

func (x *EBPFMapDiagnostics) GetMetadata() *EBPFMapSemantics {
	if x != nil {
		return x.Metadata
	}
	return nil
}

func (x *EBPFMapDiagnostics) GetObservationFallback() string {
	if x != nil {
		return x.ObservationFallback
	}
	return ""
}

type EBPFMapSemantics struct {
	state           protoimpl.MessageState `protogen:"open.v1"`
	Purpose         string                 `protobuf:"bytes,1,opt,name=purpose,proto3" json:"purpose,omitempty"`
	Lifecycle       string                 `protobuf:"bytes,2,opt,name=lifecycle,proto3" json:"lifecycle,omitempty"`
	Observable      bool                   `protobuf:"varint,3,opt,name=observable,proto3" json:"observable,omitempty"`
	Observation     string                 `protobuf:"bytes,4,opt,name=observation,proto3" json:"observation,omitempty"`
	WarningPercent  uint32                 `protobuf:"varint,5,opt,name=warningPercent,proto3" json:"warningPercent,omitempty"`
	CriticalPercent uint32                 `protobuf:"varint,6,opt,name=criticalPercent,proto3" json:"criticalPercent,omitempty"`
	unknownFields   protoimpl.UnknownFields
	sizeCache       protoimpl.SizeCache
}

func (x *EBPFMapSemantics) Reset() {
	*x = EBPFMapSemantics{}
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[6]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *EBPFMapSemantics) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*EBPFMapSemantics) ProtoMessage() {}

func (x *EBPFMapSemantics) ProtoReflect() protoreflect.Message {
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[6]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

// Deprecated: Use EBPFMapSemantics.ProtoReflect.Descriptor instead.
func (*EBPFMapSemantics) Descriptor() ([]byte, []int) {
	return file_daemon_ebpf_diagnostics_proto_rawDescGZIP(), []int{6}
}

func (x *EBPFMapSemantics) GetPurpose() string {
	if x != nil {
		return x.Purpose
	}
	return ""
}

func (x *EBPFMapSemantics) GetLifecycle() string {
	if x != nil {
		return x.Lifecycle
	}
	return ""
}

func (x *EBPFMapSemantics) GetObservable() bool {
	if x != nil {
		return x.Observable
	}
	return false
}

func (x *EBPFMapSemantics) GetObservation() string {
	if x != nil {
		return x.Observation
	}
	return ""
}

func (x *EBPFMapSemantics) GetWarningPercent() uint32 {
	if x != nil {
		return x.WarningPercent
	}
	return 0
}

func (x *EBPFMapSemantics) GetCriticalPercent() uint32 {
	if x != nil {
		return x.CriticalPercent
	}
	return 0
}

type EBPFBackendSelection struct {
	state            protoimpl.MessageState           `protogen:"open.v1"`
	Requested        string                           `protobuf:"bytes,1,opt,name=requested,proto3" json:"requested,omitempty"`
	Probed           string                           `protobuf:"bytes,2,opt,name=probed,proto3" json:"probed,omitempty"`
	Verified         bool                             `protobuf:"varint,3,opt,name=verified,proto3" json:"verified,omitempty"`
	Selected         string                           `protobuf:"bytes,4,opt,name=selected,proto3" json:"selected,omitempty"`
	Stage            string                           `protobuf:"bytes,5,opt,name=stage,proto3" json:"stage,omitempty"`
	FallbackReason   string                           `protobuf:"bytes,6,opt,name=fallbackReason,proto3" json:"fallbackReason,omitempty"`
	FallbackAttempts []*EBPFSelfBypassFallbackAttempt `protobuf:"bytes,7,rep,name=fallbackAttempts,proto3" json:"fallbackAttempts,omitempty"`
	unknownFields    protoimpl.UnknownFields
	sizeCache        protoimpl.SizeCache
}

func (x *EBPFBackendSelection) Reset() {
	*x = EBPFBackendSelection{}
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[7]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *EBPFBackendSelection) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*EBPFBackendSelection) ProtoMessage() {}

func (x *EBPFBackendSelection) ProtoReflect() protoreflect.Message {
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[7]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

// Deprecated: Use EBPFBackendSelection.ProtoReflect.Descriptor instead.
func (*EBPFBackendSelection) Descriptor() ([]byte, []int) {
	return file_daemon_ebpf_diagnostics_proto_rawDescGZIP(), []int{7}
}

func (x *EBPFBackendSelection) GetRequested() string {
	if x != nil {
		return x.Requested
	}
	return ""
}

func (x *EBPFBackendSelection) GetProbed() string {
	if x != nil {
		return x.Probed
	}
	return ""
}

func (x *EBPFBackendSelection) GetVerified() bool {
	if x != nil {
		return x.Verified
	}
	return false
}

func (x *EBPFBackendSelection) GetSelected() string {
	if x != nil {
		return x.Selected
	}
	return ""
}

func (x *EBPFBackendSelection) GetStage() string {
	if x != nil {
		return x.Stage
	}
	return ""
}

func (x *EBPFBackendSelection) GetFallbackReason() string {
	if x != nil {
		return x.FallbackReason
	}
	return ""
}

func (x *EBPFBackendSelection) GetFallbackAttempts() []*EBPFSelfBypassFallbackAttempt {
	if x != nil {
		return x.FallbackAttempts
	}
	return nil
}

type EBPFMapEntryCount struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Kind          string                 `protobuf:"bytes,1,opt,name=kind,proto3" json:"kind,omitempty"`
	Entries       uint32                 `protobuf:"varint,2,opt,name=entries,proto3" json:"entries,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *EBPFMapEntryCount) Reset() {
	*x = EBPFMapEntryCount{}
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[8]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *EBPFMapEntryCount) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*EBPFMapEntryCount) ProtoMessage() {}

func (x *EBPFMapEntryCount) ProtoReflect() protoreflect.Message {
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[8]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

// Deprecated: Use EBPFMapEntryCount.ProtoReflect.Descriptor instead.
func (*EBPFMapEntryCount) Descriptor() ([]byte, []int) {
	return file_daemon_ebpf_diagnostics_proto_rawDescGZIP(), []int{8}
}

func (x *EBPFMapEntryCount) GetKind() string {
	if x != nil {
		return x.Kind
	}
	return ""
}

func (x *EBPFMapEntryCount) GetEntries() uint32 {
	if x != nil {
		return x.Entries
	}
	return 0
}

type EBPFSelfBypassFallbackAttempt struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Candidate     string                 `protobuf:"bytes,1,opt,name=candidate,proto3" json:"candidate,omitempty"`
	Stage         string                 `protobuf:"bytes,2,opt,name=stage,proto3" json:"stage,omitempty"`
	Reason        string                 `protobuf:"bytes,3,opt,name=reason,proto3" json:"reason,omitempty"`
	Detail        string                 `protobuf:"bytes,4,opt,name=detail,proto3" json:"detail,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *EBPFSelfBypassFallbackAttempt) Reset() {
	*x = EBPFSelfBypassFallbackAttempt{}
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[9]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *EBPFSelfBypassFallbackAttempt) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*EBPFSelfBypassFallbackAttempt) ProtoMessage() {}

func (x *EBPFSelfBypassFallbackAttempt) ProtoReflect() protoreflect.Message {
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[9]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

// Deprecated: Use EBPFSelfBypassFallbackAttempt.ProtoReflect.Descriptor instead.
func (*EBPFSelfBypassFallbackAttempt) Descriptor() ([]byte, []int) {
	return file_daemon_ebpf_diagnostics_proto_rawDescGZIP(), []int{9}
}

func (x *EBPFSelfBypassFallbackAttempt) GetCandidate() string {
	if x != nil {
		return x.Candidate
	}
	return ""
}

func (x *EBPFSelfBypassFallbackAttempt) GetStage() string {
	if x != nil {
		return x.Stage
	}
	return ""
}

func (x *EBPFSelfBypassFallbackAttempt) GetReason() string {
	if x != nil {
		return x.Reason
	}
	return ""
}

func (x *EBPFSelfBypassFallbackAttempt) GetDetail() string {
	if x != nil {
		return x.Detail
	}
	return ""
}

type EBPFInboundDiagnostics struct {
	state             protoimpl.MessageState           `protogen:"open.v1"`
	InstanceID        string                           `protobuf:"bytes,109,opt,name=instanceID,proto3" json:"instanceID,omitempty"`
	ObservedAt        int64                            `protobuf:"varint,2,opt,name=observedAt,proto3" json:"observedAt,omitempty"`
	Tag               string                           `protobuf:"bytes,3,opt,name=tag,proto3" json:"tag,omitempty"`
	State             string                           `protobuf:"bytes,4,opt,name=state,proto3" json:"state,omitempty"`
	Local             *EBPFPathDiagnostics             `protobuf:"bytes,111,opt,name=local,proto3" json:"local,omitempty"`
	Shared            *EBPFPathDiagnostics             `protobuf:"bytes,112,opt,name=shared,proto3" json:"shared,omitempty"`
	SelfBypass        *EBPFSelfBypassDiagnostics       `protobuf:"bytes,113,opt,name=selfBypass,proto3" json:"selfBypass,omitempty"`
	Tc                *EBPFTCStatus                    `protobuf:"bytes,114,opt,name=tc,proto3" json:"tc,omitempty"`
	Udp               *EBPFUDPStatus                   `protobuf:"bytes,115,opt,name=udp,proto3" json:"udp,omitempty"`
	Recovery          *EBPFRecoveryStatus              `protobuf:"bytes,116,opt,name=recovery,proto3" json:"recovery,omitempty"`
	Policy            *EBPFPolicyStatus                `protobuf:"bytes,117,opt,name=policy,proto3" json:"policy,omitempty"`
	Selections        map[string]*EBPFBackendSelection `protobuf:"bytes,118,rep,name=selections,proto3" json:"selections,omitempty" protobuf_key:"bytes,1,opt,name=key" protobuf_val:"bytes,2,opt,name=value"`
	FakeIPICMPReply   bool                             `protobuf:"varint,9,opt,name=fakeIPICMPReply,proto3" json:"fakeIPICMPReply,omitempty"`
	WaitingRoles      []string                         `protobuf:"bytes,60,rep,name=waitingRoles,proto3" json:"waitingRoles,omitempty"`
	WaitingInterfaces []string                         `protobuf:"bytes,61,rep,name=waitingInterfaces,proto3" json:"waitingInterfaces,omitempty"`
	Attachments       []*EBPFAttachmentDiagnostics     `protobuf:"bytes,10,rep,name=attachments,proto3" json:"attachments,omitempty"`
	Counters          *EBPFCounters                    `protobuf:"bytes,25,opt,name=counters,proto3" json:"counters,omitempty"`
	CounterSamples    []*EBPFCounterSample             `protobuf:"bytes,110,rep,name=counterSamples,proto3" json:"counterSamples,omitempty"`
	KernelRuntime     *EBPFKernelRuntimeDiagnostics    `protobuf:"bytes,73,opt,name=kernelRuntime,proto3" json:"kernelRuntime,omitempty"`
	unknownFields     protoimpl.UnknownFields
	sizeCache         protoimpl.SizeCache
}

func (x *EBPFInboundDiagnostics) Reset() {
	*x = EBPFInboundDiagnostics{}
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[10]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *EBPFInboundDiagnostics) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*EBPFInboundDiagnostics) ProtoMessage() {}

func (x *EBPFInboundDiagnostics) ProtoReflect() protoreflect.Message {
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[10]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

// Deprecated: Use EBPFInboundDiagnostics.ProtoReflect.Descriptor instead.
func (*EBPFInboundDiagnostics) Descriptor() ([]byte, []int) {
	return file_daemon_ebpf_diagnostics_proto_rawDescGZIP(), []int{10}
}

func (x *EBPFInboundDiagnostics) GetInstanceID() string {
	if x != nil {
		return x.InstanceID
	}
	return ""
}

func (x *EBPFInboundDiagnostics) GetObservedAt() int64 {
	if x != nil {
		return x.ObservedAt
	}
	return 0
}

func (x *EBPFInboundDiagnostics) GetTag() string {
	if x != nil {
		return x.Tag
	}
	return ""
}

func (x *EBPFInboundDiagnostics) GetState() string {
	if x != nil {
		return x.State
	}
	return ""
}

func (x *EBPFInboundDiagnostics) GetLocal() *EBPFPathDiagnostics {
	if x != nil {
		return x.Local
	}
	return nil
}

func (x *EBPFInboundDiagnostics) GetShared() *EBPFPathDiagnostics {
	if x != nil {
		return x.Shared
	}
	return nil
}

func (x *EBPFInboundDiagnostics) GetSelfBypass() *EBPFSelfBypassDiagnostics {
	if x != nil {
		return x.SelfBypass
	}
	return nil
}

func (x *EBPFInboundDiagnostics) GetTc() *EBPFTCStatus {
	if x != nil {
		return x.Tc
	}
	return nil
}

func (x *EBPFInboundDiagnostics) GetUdp() *EBPFUDPStatus {
	if x != nil {
		return x.Udp
	}
	return nil
}

func (x *EBPFInboundDiagnostics) GetRecovery() *EBPFRecoveryStatus {
	if x != nil {
		return x.Recovery
	}
	return nil
}

func (x *EBPFInboundDiagnostics) GetPolicy() *EBPFPolicyStatus {
	if x != nil {
		return x.Policy
	}
	return nil
}

func (x *EBPFInboundDiagnostics) GetSelections() map[string]*EBPFBackendSelection {
	if x != nil {
		return x.Selections
	}
	return nil
}

func (x *EBPFInboundDiagnostics) GetFakeIPICMPReply() bool {
	if x != nil {
		return x.FakeIPICMPReply
	}
	return false
}

func (x *EBPFInboundDiagnostics) GetWaitingRoles() []string {
	if x != nil {
		return x.WaitingRoles
	}
	return nil
}

func (x *EBPFInboundDiagnostics) GetWaitingInterfaces() []string {
	if x != nil {
		return x.WaitingInterfaces
	}
	return nil
}

func (x *EBPFInboundDiagnostics) GetAttachments() []*EBPFAttachmentDiagnostics {
	if x != nil {
		return x.Attachments
	}
	return nil
}

func (x *EBPFInboundDiagnostics) GetCounters() *EBPFCounters {
	if x != nil {
		return x.Counters
	}
	return nil
}

func (x *EBPFInboundDiagnostics) GetCounterSamples() []*EBPFCounterSample {
	if x != nil {
		return x.CounterSamples
	}
	return nil
}

func (x *EBPFInboundDiagnostics) GetKernelRuntime() *EBPFKernelRuntimeDiagnostics {
	if x != nil {
		return x.KernelRuntime
	}
	return nil
}

type EBPFPathDiagnostics struct {
	state            protoimpl.MessageState        `protogen:"open.v1"`
	Enabled          bool                          `protobuf:"varint,1,opt,name=enabled,proto3" json:"enabled,omitempty"`
	DataPlane        string                        `protobuf:"bytes,2,opt,name=dataPlane,proto3" json:"dataPlane,omitempty"`
	CgroupAttachMode string                        `protobuf:"bytes,3,opt,name=cgroupAttachMode,proto3" json:"cgroupAttachMode,omitempty"`
	BypassRuleSet    *EBPFBypassRuleSetDiagnostics `protobuf:"bytes,4,opt,name=bypassRuleSet,proto3" json:"bypassRuleSet,omitempty"`
	unknownFields    protoimpl.UnknownFields
	sizeCache        protoimpl.SizeCache
}

func (x *EBPFPathDiagnostics) Reset() {
	*x = EBPFPathDiagnostics{}
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[11]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *EBPFPathDiagnostics) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*EBPFPathDiagnostics) ProtoMessage() {}

func (x *EBPFPathDiagnostics) ProtoReflect() protoreflect.Message {
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[11]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

// Deprecated: Use EBPFPathDiagnostics.ProtoReflect.Descriptor instead.
func (*EBPFPathDiagnostics) Descriptor() ([]byte, []int) {
	return file_daemon_ebpf_diagnostics_proto_rawDescGZIP(), []int{11}
}

func (x *EBPFPathDiagnostics) GetEnabled() bool {
	if x != nil {
		return x.Enabled
	}
	return false
}

func (x *EBPFPathDiagnostics) GetDataPlane() string {
	if x != nil {
		return x.DataPlane
	}
	return ""
}

func (x *EBPFPathDiagnostics) GetCgroupAttachMode() string {
	if x != nil {
		return x.CgroupAttachMode
	}
	return ""
}

func (x *EBPFPathDiagnostics) GetBypassRuleSet() *EBPFBypassRuleSetDiagnostics {
	if x != nil {
		return x.BypassRuleSet
	}
	return nil
}

type EBPFSelfBypassDiagnostics struct {
	state            protoimpl.MessageState           `protogen:"open.v1"`
	Decision         string                           `protobuf:"bytes,1,opt,name=decision,proto3" json:"decision,omitempty"`
	Producer         string                           `protobuf:"bytes,2,opt,name=producer,proto3" json:"producer,omitempty"`
	Visibility       string                           `protobuf:"bytes,3,opt,name=visibility,proto3" json:"visibility,omitempty"`
	Cleanup          string                           `protobuf:"bytes,4,opt,name=cleanup,proto3" json:"cleanup,omitempty"`
	Reclaim          string                           `protobuf:"bytes,5,opt,name=reclaim,proto3" json:"reclaim,omitempty"`
	Attachment       string                           `protobuf:"bytes,6,opt,name=attachment,proto3" json:"attachment,omitempty"`
	FallbackReason   string                           `protobuf:"bytes,7,opt,name=fallbackReason,proto3" json:"fallbackReason,omitempty"`
	ReclaimAttempts  uint64                           `protobuf:"varint,8,opt,name=reclaimAttempts,proto3" json:"reclaimAttempts,omitempty"`
	ReclaimedSockets uint64                           `protobuf:"varint,9,opt,name=reclaimedSockets,proto3" json:"reclaimedSockets,omitempty"`
	ReclaimFailures  uint64                           `protobuf:"varint,10,opt,name=reclaimFailures,proto3" json:"reclaimFailures,omitempty"`
	ReclaimLastAt    *int64                           `protobuf:"varint,11,opt,name=reclaimLastAt,proto3,oneof" json:"reclaimLastAt,omitempty"`
	StorageFailures  uint64                           `protobuf:"varint,12,opt,name=storageFailures,proto3" json:"storageFailures,omitempty"`
	CookieFallbacks  uint64                           `protobuf:"varint,13,opt,name=cookieFallbacks,proto3" json:"cookieFallbacks,omitempty"`
	FallbackAttempts []*EBPFSelfBypassFallbackAttempt `protobuf:"bytes,14,rep,name=fallbackAttempts,proto3" json:"fallbackAttempts,omitempty"`
	unknownFields    protoimpl.UnknownFields
	sizeCache        protoimpl.SizeCache
}

func (x *EBPFSelfBypassDiagnostics) Reset() {
	*x = EBPFSelfBypassDiagnostics{}
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[12]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *EBPFSelfBypassDiagnostics) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*EBPFSelfBypassDiagnostics) ProtoMessage() {}

func (x *EBPFSelfBypassDiagnostics) ProtoReflect() protoreflect.Message {
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[12]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

// Deprecated: Use EBPFSelfBypassDiagnostics.ProtoReflect.Descriptor instead.
func (*EBPFSelfBypassDiagnostics) Descriptor() ([]byte, []int) {
	return file_daemon_ebpf_diagnostics_proto_rawDescGZIP(), []int{12}
}

func (x *EBPFSelfBypassDiagnostics) GetDecision() string {
	if x != nil {
		return x.Decision
	}
	return ""
}

func (x *EBPFSelfBypassDiagnostics) GetProducer() string {
	if x != nil {
		return x.Producer
	}
	return ""
}

func (x *EBPFSelfBypassDiagnostics) GetVisibility() string {
	if x != nil {
		return x.Visibility
	}
	return ""
}

func (x *EBPFSelfBypassDiagnostics) GetCleanup() string {
	if x != nil {
		return x.Cleanup
	}
	return ""
}

func (x *EBPFSelfBypassDiagnostics) GetReclaim() string {
	if x != nil {
		return x.Reclaim
	}
	return ""
}

func (x *EBPFSelfBypassDiagnostics) GetAttachment() string {
	if x != nil {
		return x.Attachment
	}
	return ""
}

func (x *EBPFSelfBypassDiagnostics) GetFallbackReason() string {
	if x != nil {
		return x.FallbackReason
	}
	return ""
}

func (x *EBPFSelfBypassDiagnostics) GetReclaimAttempts() uint64 {
	if x != nil {
		return x.ReclaimAttempts
	}
	return 0
}

func (x *EBPFSelfBypassDiagnostics) GetReclaimedSockets() uint64 {
	if x != nil {
		return x.ReclaimedSockets
	}
	return 0
}

func (x *EBPFSelfBypassDiagnostics) GetReclaimFailures() uint64 {
	if x != nil {
		return x.ReclaimFailures
	}
	return 0
}

func (x *EBPFSelfBypassDiagnostics) GetReclaimLastAt() int64 {
	if x != nil && x.ReclaimLastAt != nil {
		return *x.ReclaimLastAt
	}
	return 0
}

func (x *EBPFSelfBypassDiagnostics) GetStorageFailures() uint64 {
	if x != nil {
		return x.StorageFailures
	}
	return 0
}

func (x *EBPFSelfBypassDiagnostics) GetCookieFallbacks() uint64 {
	if x != nil {
		return x.CookieFallbacks
	}
	return 0
}

func (x *EBPFSelfBypassDiagnostics) GetFallbackAttempts() []*EBPFSelfBypassFallbackAttempt {
	if x != nil {
		return x.FallbackAttempts
	}
	return nil
}

type EBPFTCStatus struct {
	state                     protoimpl.MessageState  `protogen:"open.v1"`
	BackendMode               string                  `protobuf:"bytes,1,opt,name=backendMode,proto3" json:"backendMode,omitempty"`
	ListenerLookupMode        string                  `protobuf:"bytes,2,opt,name=listenerLookupMode,proto3" json:"listenerLookupMode,omitempty"`
	AttachmentMode            string                  `protobuf:"bytes,3,opt,name=attachmentMode,proto3" json:"attachmentMode,omitempty"`
	DeliveryInterface         string                  `protobuf:"bytes,4,opt,name=deliveryInterface,proto3" json:"deliveryInterface,omitempty"`
	DeliveryInterfaceIndex    int32                   `protobuf:"varint,5,opt,name=deliveryInterfaceIndex,proto3" json:"deliveryInterfaceIndex,omitempty"`
	NetworkNamespace          string                  `protobuf:"bytes,6,opt,name=networkNamespace,proto3" json:"networkNamespace,omitempty"`
	RoutingMark               uint32                  `protobuf:"varint,7,opt,name=routingMark,proto3" json:"routingMark,omitempty"`
	RoutingTable              int32                   `protobuf:"varint,8,opt,name=routingTable,proto3" json:"routingTable,omitempty"`
	RoutingPriority           int32                   `protobuf:"varint,9,opt,name=routingPriority,proto3" json:"routingPriority,omitempty"`
	RoutingSlot               int32                   `protobuf:"varint,10,opt,name=routingSlot,proto3" json:"routingSlot,omitempty"`
	AttachmentCount           int32                   `protobuf:"varint,11,opt,name=attachmentCount,proto3" json:"attachmentCount,omitempty"`
	RetiredAttachmentCount    int32                   `protobuf:"varint,12,opt,name=retiredAttachmentCount,proto3" json:"retiredAttachmentCount,omitempty"`
	RetiredDeliveryCount      int32                   `protobuf:"varint,13,opt,name=retiredDeliveryCount,proto3" json:"retiredDeliveryCount,omitempty"`
	RequiresRebuild           bool                    `protobuf:"varint,14,opt,name=requiresRebuild,proto3" json:"requiresRebuild,omitempty"`
	HealthStatus              string                  `protobuf:"bytes,15,opt,name=healthStatus,proto3" json:"healthStatus,omitempty"`
	LastHealthCheckAt         *int64                  `protobuf:"varint,16,opt,name=lastHealthCheckAt,proto3,oneof" json:"lastHealthCheckAt,omitempty"`
	LastReconcileAt           *int64                  `protobuf:"varint,17,opt,name=lastReconcileAt,proto3,oneof" json:"lastReconcileAt,omitempty"`
	NetworkGeneration         uint64                  `protobuf:"varint,18,opt,name=networkGeneration,proto3" json:"networkGeneration,omitempty"`
	Assignment                *EBPFTCAssignmentStatus `protobuf:"bytes,19,opt,name=assignment,proto3" json:"assignment,omitempty"`
	Returns                   *EBPFTCReturnStatus     `protobuf:"bytes,20,opt,name=returns,proto3" json:"returns,omitempty"`
	UdpListenerLookupMode     string                  `protobuf:"bytes,21,opt,name=udpListenerLookupMode,proto3" json:"udpListenerLookupMode,omitempty"`
	UdpListenerLookupFallback string                  `protobuf:"bytes,22,opt,name=udpListenerLookupFallback,proto3" json:"udpListenerLookupFallback,omitempty"`
	unknownFields             protoimpl.UnknownFields
	sizeCache                 protoimpl.SizeCache
}

func (x *EBPFTCStatus) Reset() {
	*x = EBPFTCStatus{}
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[13]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *EBPFTCStatus) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*EBPFTCStatus) ProtoMessage() {}

func (x *EBPFTCStatus) ProtoReflect() protoreflect.Message {
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[13]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

// Deprecated: Use EBPFTCStatus.ProtoReflect.Descriptor instead.
func (*EBPFTCStatus) Descriptor() ([]byte, []int) {
	return file_daemon_ebpf_diagnostics_proto_rawDescGZIP(), []int{13}
}

func (x *EBPFTCStatus) GetBackendMode() string {
	if x != nil {
		return x.BackendMode
	}
	return ""
}

func (x *EBPFTCStatus) GetListenerLookupMode() string {
	if x != nil {
		return x.ListenerLookupMode
	}
	return ""
}

func (x *EBPFTCStatus) GetAttachmentMode() string {
	if x != nil {
		return x.AttachmentMode
	}
	return ""
}

func (x *EBPFTCStatus) GetDeliveryInterface() string {
	if x != nil {
		return x.DeliveryInterface
	}
	return ""
}

func (x *EBPFTCStatus) GetDeliveryInterfaceIndex() int32 {
	if x != nil {
		return x.DeliveryInterfaceIndex
	}
	return 0
}

func (x *EBPFTCStatus) GetNetworkNamespace() string {
	if x != nil {
		return x.NetworkNamespace
	}
	return ""
}

func (x *EBPFTCStatus) GetRoutingMark() uint32 {
	if x != nil {
		return x.RoutingMark
	}
	return 0
}

func (x *EBPFTCStatus) GetRoutingTable() int32 {
	if x != nil {
		return x.RoutingTable
	}
	return 0
}

func (x *EBPFTCStatus) GetRoutingPriority() int32 {
	if x != nil {
		return x.RoutingPriority
	}
	return 0
}

func (x *EBPFTCStatus) GetRoutingSlot() int32 {
	if x != nil {
		return x.RoutingSlot
	}
	return 0
}

func (x *EBPFTCStatus) GetAttachmentCount() int32 {
	if x != nil {
		return x.AttachmentCount
	}
	return 0
}

func (x *EBPFTCStatus) GetRetiredAttachmentCount() int32 {
	if x != nil {
		return x.RetiredAttachmentCount
	}
	return 0
}

func (x *EBPFTCStatus) GetRetiredDeliveryCount() int32 {
	if x != nil {
		return x.RetiredDeliveryCount
	}
	return 0
}

func (x *EBPFTCStatus) GetRequiresRebuild() bool {
	if x != nil {
		return x.RequiresRebuild
	}
	return false
}

func (x *EBPFTCStatus) GetHealthStatus() string {
	if x != nil {
		return x.HealthStatus
	}
	return ""
}

func (x *EBPFTCStatus) GetLastHealthCheckAt() int64 {
	if x != nil && x.LastHealthCheckAt != nil {
		return *x.LastHealthCheckAt
	}
	return 0
}

func (x *EBPFTCStatus) GetLastReconcileAt() int64 {
	if x != nil && x.LastReconcileAt != nil {
		return *x.LastReconcileAt
	}
	return 0
}

func (x *EBPFTCStatus) GetNetworkGeneration() uint64 {
	if x != nil {
		return x.NetworkGeneration
	}
	return 0
}

func (x *EBPFTCStatus) GetAssignment() *EBPFTCAssignmentStatus {
	if x != nil {
		return x.Assignment
	}
	return nil
}

func (x *EBPFTCStatus) GetReturns() *EBPFTCReturnStatus {
	if x != nil {
		return x.Returns
	}
	return nil
}

func (x *EBPFTCStatus) GetUdpListenerLookupMode() string {
	if x != nil {
		return x.UdpListenerLookupMode
	}
	return ""
}

func (x *EBPFTCStatus) GetUdpListenerLookupFallback() string {
	if x != nil {
		return x.UdpListenerLookupFallback
	}
	return ""
}

type EBPFTCAssignmentStatus struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	UsageKnown    bool                   `protobuf:"varint,1,opt,name=usageKnown,proto3" json:"usageKnown,omitempty"`
	Entries       uint64                 `protobuf:"varint,2,opt,name=entries,proto3" json:"entries,omitempty"`
	Capacity      uint64                 `protobuf:"varint,3,opt,name=capacity,proto3" json:"capacity,omitempty"`
	SampledPeak   uint64                 `protobuf:"varint,4,opt,name=sampledPeak,proto3" json:"sampledPeak,omitempty"`
	Pressure      bool                   `protobuf:"varint,5,opt,name=pressure,proto3" json:"pressure,omitempty"`
	Runs          uint64                 `protobuf:"varint,6,opt,name=runs,proto3" json:"runs,omitempty"`
	Partial       uint64                 `protobuf:"varint,7,opt,name=partial,proto3" json:"partial,omitempty"`
	Scanned       uint64                 `protobuf:"varint,8,opt,name=scanned,proto3" json:"scanned,omitempty"`
	Removed       uint64                 `protobuf:"varint,9,opt,name=removed,proto3" json:"removed,omitempty"`
	Missing       uint64                 `protobuf:"varint,10,opt,name=missing,proto3" json:"missing,omitempty"`
	Superseded    uint64                 `protobuf:"varint,11,opt,name=superseded,proto3" json:"superseded,omitempty"`
	InFlight      uint64                 `protobuf:"varint,12,opt,name=inFlight,proto3" json:"inFlight,omitempty"`
	Complete      bool                   `protobuf:"varint,13,opt,name=complete,proto3" json:"complete,omitempty"`
	Failure       string                 `protobuf:"bytes,14,opt,name=failure,proto3" json:"failure,omitempty"`
	FailureMap    string                 `protobuf:"bytes,15,opt,name=failureMap,proto3" json:"failureMap,omitempty"`
	LastAt        *int64                 `protobuf:"varint,16,opt,name=lastAt,proto3,oneof" json:"lastAt,omitempty"`
	PartialAt     *int64                 `protobuf:"varint,17,opt,name=partialAt,proto3,oneof" json:"partialAt,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *EBPFTCAssignmentStatus) Reset() {
	*x = EBPFTCAssignmentStatus{}
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[14]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *EBPFTCAssignmentStatus) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*EBPFTCAssignmentStatus) ProtoMessage() {}

func (x *EBPFTCAssignmentStatus) ProtoReflect() protoreflect.Message {
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[14]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

// Deprecated: Use EBPFTCAssignmentStatus.ProtoReflect.Descriptor instead.
func (*EBPFTCAssignmentStatus) Descriptor() ([]byte, []int) {
	return file_daemon_ebpf_diagnostics_proto_rawDescGZIP(), []int{14}
}

func (x *EBPFTCAssignmentStatus) GetUsageKnown() bool {
	if x != nil {
		return x.UsageKnown
	}
	return false
}

func (x *EBPFTCAssignmentStatus) GetEntries() uint64 {
	if x != nil {
		return x.Entries
	}
	return 0
}

func (x *EBPFTCAssignmentStatus) GetCapacity() uint64 {
	if x != nil {
		return x.Capacity
	}
	return 0
}

func (x *EBPFTCAssignmentStatus) GetSampledPeak() uint64 {
	if x != nil {
		return x.SampledPeak
	}
	return 0
}

func (x *EBPFTCAssignmentStatus) GetPressure() bool {
	if x != nil {
		return x.Pressure
	}
	return false
}

func (x *EBPFTCAssignmentStatus) GetRuns() uint64 {
	if x != nil {
		return x.Runs
	}
	return 0
}

func (x *EBPFTCAssignmentStatus) GetPartial() uint64 {
	if x != nil {
		return x.Partial
	}
	return 0
}

func (x *EBPFTCAssignmentStatus) GetScanned() uint64 {
	if x != nil {
		return x.Scanned
	}
	return 0
}

func (x *EBPFTCAssignmentStatus) GetRemoved() uint64 {
	if x != nil {
		return x.Removed
	}
	return 0
}

func (x *EBPFTCAssignmentStatus) GetMissing() uint64 {
	if x != nil {
		return x.Missing
	}
	return 0
}

func (x *EBPFTCAssignmentStatus) GetSuperseded() uint64 {
	if x != nil {
		return x.Superseded
	}
	return 0
}

func (x *EBPFTCAssignmentStatus) GetInFlight() uint64 {
	if x != nil {
		return x.InFlight
	}
	return 0
}

func (x *EBPFTCAssignmentStatus) GetComplete() bool {
	if x != nil {
		return x.Complete
	}
	return false
}

func (x *EBPFTCAssignmentStatus) GetFailure() string {
	if x != nil {
		return x.Failure
	}
	return ""
}

func (x *EBPFTCAssignmentStatus) GetFailureMap() string {
	if x != nil {
		return x.FailureMap
	}
	return ""
}

func (x *EBPFTCAssignmentStatus) GetLastAt() int64 {
	if x != nil && x.LastAt != nil {
		return *x.LastAt
	}
	return 0
}

func (x *EBPFTCAssignmentStatus) GetPartialAt() int64 {
	if x != nil && x.PartialAt != nil {
		return *x.PartialAt
	}
	return 0
}

type EBPFTCReturnStatus struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	UsageKnown    bool                   `protobuf:"varint,1,opt,name=usageKnown,proto3" json:"usageKnown,omitempty"`
	Entries       uint64                 `protobuf:"varint,2,opt,name=entries,proto3" json:"entries,omitempty"`
	Capacity      uint64                 `protobuf:"varint,3,opt,name=capacity,proto3" json:"capacity,omitempty"`
	SampledPeak   uint64                 `protobuf:"varint,4,opt,name=sampledPeak,proto3" json:"sampledPeak,omitempty"`
	Scanned       uint64                 `protobuf:"varint,5,opt,name=scanned,proto3" json:"scanned,omitempty"`
	Removed       uint64                 `protobuf:"varint,6,opt,name=removed,proto3" json:"removed,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *EBPFTCReturnStatus) Reset() {
	*x = EBPFTCReturnStatus{}
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[15]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *EBPFTCReturnStatus) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*EBPFTCReturnStatus) ProtoMessage() {}

func (x *EBPFTCReturnStatus) ProtoReflect() protoreflect.Message {
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[15]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

// Deprecated: Use EBPFTCReturnStatus.ProtoReflect.Descriptor instead.
func (*EBPFTCReturnStatus) Descriptor() ([]byte, []int) {
	return file_daemon_ebpf_diagnostics_proto_rawDescGZIP(), []int{15}
}

func (x *EBPFTCReturnStatus) GetUsageKnown() bool {
	if x != nil {
		return x.UsageKnown
	}
	return false
}

func (x *EBPFTCReturnStatus) GetEntries() uint64 {
	if x != nil {
		return x.Entries
	}
	return 0
}

func (x *EBPFTCReturnStatus) GetCapacity() uint64 {
	if x != nil {
		return x.Capacity
	}
	return 0
}

func (x *EBPFTCReturnStatus) GetSampledPeak() uint64 {
	if x != nil {
		return x.SampledPeak
	}
	return 0
}

func (x *EBPFTCReturnStatus) GetScanned() uint64 {
	if x != nil {
		return x.Scanned
	}
	return 0
}

func (x *EBPFTCReturnStatus) GetRemoved() uint64 {
	if x != nil {
		return x.Removed
	}
	return 0
}

type EBPFUDPStatus struct {
	state                 protoimpl.MessageState         `protogen:"open.v1"`
	SessionCount          int64                          `protobuf:"varint,1,opt,name=sessionCount,proto3" json:"sessionCount,omitempty"`
	CleanupMode           string                         `protobuf:"bytes,2,opt,name=cleanupMode,proto3" json:"cleanupMode,omitempty"`
	UserspaceCleanupMode  string                         `protobuf:"bytes,3,opt,name=userspaceCleanupMode,proto3" json:"userspaceCleanupMode,omitempty"`
	StorageMode           string                         `protobuf:"bytes,4,opt,name=storageMode,proto3" json:"storageMode,omitempty"`
	TimeMode              string                         `protobuf:"bytes,5,opt,name=timeMode,proto3" json:"timeMode,omitempty"`
	State                 string                         `protobuf:"bytes,6,opt,name=state,proto3" json:"state,omitempty"`
	RecoveryMode          string                         `protobuf:"bytes,7,opt,name=recoveryMode,proto3" json:"recoveryMode,omitempty"`
	MapPressure           string                         `protobuf:"bytes,8,opt,name=mapPressure,proto3" json:"mapPressure,omitempty"`
	NetworkGeneration     uint32                         `protobuf:"varint,9,opt,name=networkGeneration,proto3" json:"networkGeneration,omitempty"`
	ReleaseObserver       bool                           `protobuf:"varint,10,opt,name=releaseObserver,proto3" json:"releaseObserver,omitempty"`
	ReleaseFallbackReason string                         `protobuf:"bytes,11,opt,name=releaseFallbackReason,proto3" json:"releaseFallbackReason,omitempty"`
	ReleaseProgram        string                         `protobuf:"bytes,12,opt,name=releaseProgram,proto3" json:"releaseProgram,omitempty"`
	Nat                   *EBPFUDPNATDiagnostics         `protobuf:"bytes,13,opt,name=nat,proto3" json:"nat,omitempty"`
	ReplySockets          *EBPFUDPReplySocketDiagnostics `protobuf:"bytes,14,opt,name=replySockets,proto3" json:"replySockets,omitempty"`
	Receive               []*EBPFUDPReceiveDiagnostics   `protobuf:"bytes,15,rep,name=receive,proto3" json:"receive,omitempty"`
	unknownFields         protoimpl.UnknownFields
	sizeCache             protoimpl.SizeCache
}

func (x *EBPFUDPStatus) Reset() {
	*x = EBPFUDPStatus{}
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[16]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *EBPFUDPStatus) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*EBPFUDPStatus) ProtoMessage() {}

func (x *EBPFUDPStatus) ProtoReflect() protoreflect.Message {
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[16]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

// Deprecated: Use EBPFUDPStatus.ProtoReflect.Descriptor instead.
func (*EBPFUDPStatus) Descriptor() ([]byte, []int) {
	return file_daemon_ebpf_diagnostics_proto_rawDescGZIP(), []int{16}
}

func (x *EBPFUDPStatus) GetSessionCount() int64 {
	if x != nil {
		return x.SessionCount
	}
	return 0
}

func (x *EBPFUDPStatus) GetCleanupMode() string {
	if x != nil {
		return x.CleanupMode
	}
	return ""
}

func (x *EBPFUDPStatus) GetUserspaceCleanupMode() string {
	if x != nil {
		return x.UserspaceCleanupMode
	}
	return ""
}

func (x *EBPFUDPStatus) GetStorageMode() string {
	if x != nil {
		return x.StorageMode
	}
	return ""
}

func (x *EBPFUDPStatus) GetTimeMode() string {
	if x != nil {
		return x.TimeMode
	}
	return ""
}

func (x *EBPFUDPStatus) GetState() string {
	if x != nil {
		return x.State
	}
	return ""
}

func (x *EBPFUDPStatus) GetRecoveryMode() string {
	if x != nil {
		return x.RecoveryMode
	}
	return ""
}

func (x *EBPFUDPStatus) GetMapPressure() string {
	if x != nil {
		return x.MapPressure
	}
	return ""
}

func (x *EBPFUDPStatus) GetNetworkGeneration() uint32 {
	if x != nil {
		return x.NetworkGeneration
	}
	return 0
}

func (x *EBPFUDPStatus) GetReleaseObserver() bool {
	if x != nil {
		return x.ReleaseObserver
	}
	return false
}

func (x *EBPFUDPStatus) GetReleaseFallbackReason() string {
	if x != nil {
		return x.ReleaseFallbackReason
	}
	return ""
}

func (x *EBPFUDPStatus) GetReleaseProgram() string {
	if x != nil {
		return x.ReleaseProgram
	}
	return ""
}

func (x *EBPFUDPStatus) GetNat() *EBPFUDPNATDiagnostics {
	if x != nil {
		return x.Nat
	}
	return nil
}

func (x *EBPFUDPStatus) GetReplySockets() *EBPFUDPReplySocketDiagnostics {
	if x != nil {
		return x.ReplySockets
	}
	return nil
}

func (x *EBPFUDPStatus) GetReceive() []*EBPFUDPReceiveDiagnostics {
	if x != nil {
		return x.Receive
	}
	return nil
}

type EBPFRecoveryStatus struct {
	state                   protoimpl.MessageState        `protogen:"open.v1"`
	LastError               string                        `protobuf:"bytes,1,opt,name=lastError,proto3" json:"lastError,omitempty"`
	CurrentIssue            string                        `protobuf:"bytes,2,opt,name=currentIssue,proto3" json:"currentIssue,omitempty"`
	LastErrorAt             *int64                        `protobuf:"varint,3,opt,name=lastErrorAt,proto3,oneof" json:"lastErrorAt,omitempty"`
	LastRecoveryAt          *int64                        `protobuf:"varint,4,opt,name=lastRecoveryAt,proto3,oneof" json:"lastRecoveryAt,omitempty"`
	Pending                 bool                          `protobuf:"varint,5,opt,name=pending,proto3" json:"pending,omitempty"`
	Unrecoverable           bool                          `protobuf:"varint,6,opt,name=unrecoverable,proto3" json:"unrecoverable,omitempty"`
	NextRetryAt             *int64                        `protobuf:"varint,7,opt,name=nextRetryAt,proto3,oneof" json:"nextRetryAt,omitempty"`
	CgroupRingbufDrops      uint64                        `protobuf:"varint,8,opt,name=cgroupRingbufDrops,proto3" json:"cgroupRingbufDrops,omitempty"`
	CgroupQueueOverflows    uint64                        `protobuf:"varint,9,opt,name=cgroupQueueOverflows,proto3" json:"cgroupQueueOverflows,omitempty"`
	CgroupQueueOverflowAt   *int64                        `protobuf:"varint,10,opt,name=cgroupQueueOverflowAt,proto3,oneof" json:"cgroupQueueOverflowAt,omitempty"`
	CgroupDeadlineOverflows uint64                        `protobuf:"varint,11,opt,name=cgroupDeadlineOverflows,proto3" json:"cgroupDeadlineOverflows,omitempty"`
	CgroupReaderFailures    uint64                        `protobuf:"varint,12,opt,name=cgroupReaderFailures,proto3" json:"cgroupReaderFailures,omitempty"`
	CgroupSweeps            uint64                        `protobuf:"varint,13,opt,name=cgroupSweeps,proto3" json:"cgroupSweeps,omitempty"`
	CgroupPartialSweeps     uint64                        `protobuf:"varint,14,opt,name=cgroupPartialSweeps,proto3" json:"cgroupPartialSweeps,omitempty"`
	CgroupSweepFailures     uint64                        `protobuf:"varint,15,opt,name=cgroupSweepFailures,proto3" json:"cgroupSweepFailures,omitempty"`
	CgroupRingbufDropsKnown bool                          `protobuf:"varint,16,opt,name=cgroupRingbufDropsKnown,proto3" json:"cgroupRingbufDropsKnown,omitempty"`
	CgroupReclaim           *EBPFCgroupReclaimDiagnostics `protobuf:"bytes,17,opt,name=cgroupReclaim,proto3" json:"cgroupReclaim,omitempty"`
	unknownFields           protoimpl.UnknownFields
	sizeCache               protoimpl.SizeCache
}

func (x *EBPFRecoveryStatus) Reset() {
	*x = EBPFRecoveryStatus{}
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[17]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *EBPFRecoveryStatus) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*EBPFRecoveryStatus) ProtoMessage() {}

func (x *EBPFRecoveryStatus) ProtoReflect() protoreflect.Message {
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[17]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

// Deprecated: Use EBPFRecoveryStatus.ProtoReflect.Descriptor instead.
func (*EBPFRecoveryStatus) Descriptor() ([]byte, []int) {
	return file_daemon_ebpf_diagnostics_proto_rawDescGZIP(), []int{17}
}

func (x *EBPFRecoveryStatus) GetLastError() string {
	if x != nil {
		return x.LastError
	}
	return ""
}

func (x *EBPFRecoveryStatus) GetCurrentIssue() string {
	if x != nil {
		return x.CurrentIssue
	}
	return ""
}

func (x *EBPFRecoveryStatus) GetLastErrorAt() int64 {
	if x != nil && x.LastErrorAt != nil {
		return *x.LastErrorAt
	}
	return 0
}

func (x *EBPFRecoveryStatus) GetLastRecoveryAt() int64 {
	if x != nil && x.LastRecoveryAt != nil {
		return *x.LastRecoveryAt
	}
	return 0
}

func (x *EBPFRecoveryStatus) GetPending() bool {
	if x != nil {
		return x.Pending
	}
	return false
}

func (x *EBPFRecoveryStatus) GetUnrecoverable() bool {
	if x != nil {
		return x.Unrecoverable
	}
	return false
}

func (x *EBPFRecoveryStatus) GetNextRetryAt() int64 {
	if x != nil && x.NextRetryAt != nil {
		return *x.NextRetryAt
	}
	return 0
}

func (x *EBPFRecoveryStatus) GetCgroupRingbufDrops() uint64 {
	if x != nil {
		return x.CgroupRingbufDrops
	}
	return 0
}

func (x *EBPFRecoveryStatus) GetCgroupQueueOverflows() uint64 {
	if x != nil {
		return x.CgroupQueueOverflows
	}
	return 0
}

func (x *EBPFRecoveryStatus) GetCgroupQueueOverflowAt() int64 {
	if x != nil && x.CgroupQueueOverflowAt != nil {
		return *x.CgroupQueueOverflowAt
	}
	return 0
}

func (x *EBPFRecoveryStatus) GetCgroupDeadlineOverflows() uint64 {
	if x != nil {
		return x.CgroupDeadlineOverflows
	}
	return 0
}

func (x *EBPFRecoveryStatus) GetCgroupReaderFailures() uint64 {
	if x != nil {
		return x.CgroupReaderFailures
	}
	return 0
}

func (x *EBPFRecoveryStatus) GetCgroupSweeps() uint64 {
	if x != nil {
		return x.CgroupSweeps
	}
	return 0
}

func (x *EBPFRecoveryStatus) GetCgroupPartialSweeps() uint64 {
	if x != nil {
		return x.CgroupPartialSweeps
	}
	return 0
}

func (x *EBPFRecoveryStatus) GetCgroupSweepFailures() uint64 {
	if x != nil {
		return x.CgroupSweepFailures
	}
	return 0
}

func (x *EBPFRecoveryStatus) GetCgroupRingbufDropsKnown() bool {
	if x != nil {
		return x.CgroupRingbufDropsKnown
	}
	return false
}

func (x *EBPFRecoveryStatus) GetCgroupReclaim() *EBPFCgroupReclaimDiagnostics {
	if x != nil {
		return x.CgroupReclaim
	}
	return nil
}

type EBPFCgroupReclaimDiagnostics struct {
	state                 protoimpl.MessageState `protogen:"open.v1"`
	Scans                 uint64                 `protobuf:"varint,1,opt,name=scans,proto3" json:"scans,omitempty"`
	ScannedEntries        uint64                 `protobuf:"varint,2,opt,name=scannedEntries,proto3" json:"scannedEntries,omitempty"`
	CandidateDuplicates   uint64                 `protobuf:"varint,3,opt,name=candidateDuplicates,proto3" json:"candidateDuplicates,omitempty"`
	ReclaimedSockets      uint64                 `protobuf:"varint,4,opt,name=reclaimedSockets,proto3" json:"reclaimedSockets,omitempty"`
	SkippedScans          uint64                 `protobuf:"varint,5,opt,name=skippedScans,proto3" json:"skippedScans,omitempty"`
	LastSkipReason        string                 `protobuf:"bytes,6,opt,name=lastSkipReason,proto3" json:"lastSkipReason,omitempty"`
	Failures              uint64                 `protobuf:"varint,7,opt,name=failures,proto3" json:"failures,omitempty"`
	Pressure              bool                   `protobuf:"varint,8,opt,name=pressure,proto3" json:"pressure,omitempty"`
	PressureActivations   uint64                 `protobuf:"varint,9,opt,name=pressureActivations,proto3" json:"pressureActivations,omitempty"`
	NamespaceChecks       uint64                 `protobuf:"varint,10,opt,name=namespaceChecks,proto3" json:"namespaceChecks,omitempty"`
	SocketDumps           uint64                 `protobuf:"varint,11,opt,name=socketDumps,proto3" json:"socketDumps,omitempty"`
	DumpCookies           uint64                 `protobuf:"varint,12,opt,name=dumpCookies,proto3" json:"dumpCookies,omitempty"`
	NamespaceTimeNS       uint64                 `protobuf:"varint,13,opt,name=namespaceTimeNS,proto3" json:"namespaceTimeNS,omitempty"`
	DumpTimeNS            uint64                 `protobuf:"varint,14,opt,name=dumpTimeNS,proto3" json:"dumpTimeNS,omitempty"`
	Backend               string                 `protobuf:"bytes,15,opt,name=backend,proto3" json:"backend,omitempty"`
	FallbackReason        string                 `protobuf:"bytes,16,opt,name=fallbackReason,proto3" json:"fallbackReason,omitempty"`
	ReconcileIntervalNS   int64                  `protobuf:"varint,17,opt,name=reconcileIntervalNS,proto3" json:"reconcileIntervalNS,omitempty"`
	DestroyEvents         uint64                 `protobuf:"varint,18,opt,name=destroyEvents,proto3" json:"destroyEvents,omitempty"`
	DestroyReclaimed      uint64                 `protobuf:"varint,19,opt,name=destroyReclaimed,proto3" json:"destroyReclaimed,omitempty"`
	DestroyLossIncidents  uint64                 `protobuf:"varint,20,opt,name=destroyLossIncidents,proto3" json:"destroyLossIncidents,omitempty"`
	DestroyQueueOverflows uint64                 `protobuf:"varint,21,opt,name=destroyQueueOverflows,proto3" json:"destroyQueueOverflows,omitempty"`
	DestroyReaderFailures uint64                 `protobuf:"varint,22,opt,name=destroyReaderFailures,proto3" json:"destroyReaderFailures,omitempty"`
	unknownFields         protoimpl.UnknownFields
	sizeCache             protoimpl.SizeCache
}

func (x *EBPFCgroupReclaimDiagnostics) Reset() {
	*x = EBPFCgroupReclaimDiagnostics{}
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[18]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *EBPFCgroupReclaimDiagnostics) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*EBPFCgroupReclaimDiagnostics) ProtoMessage() {}

func (x *EBPFCgroupReclaimDiagnostics) ProtoReflect() protoreflect.Message {
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[18]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

// Deprecated: Use EBPFCgroupReclaimDiagnostics.ProtoReflect.Descriptor instead.
func (*EBPFCgroupReclaimDiagnostics) Descriptor() ([]byte, []int) {
	return file_daemon_ebpf_diagnostics_proto_rawDescGZIP(), []int{18}
}

func (x *EBPFCgroupReclaimDiagnostics) GetScans() uint64 {
	if x != nil {
		return x.Scans
	}
	return 0
}

func (x *EBPFCgroupReclaimDiagnostics) GetScannedEntries() uint64 {
	if x != nil {
		return x.ScannedEntries
	}
	return 0
}

func (x *EBPFCgroupReclaimDiagnostics) GetCandidateDuplicates() uint64 {
	if x != nil {
		return x.CandidateDuplicates
	}
	return 0
}

func (x *EBPFCgroupReclaimDiagnostics) GetReclaimedSockets() uint64 {
	if x != nil {
		return x.ReclaimedSockets
	}
	return 0
}

func (x *EBPFCgroupReclaimDiagnostics) GetSkippedScans() uint64 {
	if x != nil {
		return x.SkippedScans
	}
	return 0
}

func (x *EBPFCgroupReclaimDiagnostics) GetLastSkipReason() string {
	if x != nil {
		return x.LastSkipReason
	}
	return ""
}

func (x *EBPFCgroupReclaimDiagnostics) GetFailures() uint64 {
	if x != nil {
		return x.Failures
	}
	return 0
}

func (x *EBPFCgroupReclaimDiagnostics) GetPressure() bool {
	if x != nil {
		return x.Pressure
	}
	return false
}

func (x *EBPFCgroupReclaimDiagnostics) GetPressureActivations() uint64 {
	if x != nil {
		return x.PressureActivations
	}
	return 0
}

func (x *EBPFCgroupReclaimDiagnostics) GetNamespaceChecks() uint64 {
	if x != nil {
		return x.NamespaceChecks
	}
	return 0
}

func (x *EBPFCgroupReclaimDiagnostics) GetSocketDumps() uint64 {
	if x != nil {
		return x.SocketDumps
	}
	return 0
}

func (x *EBPFCgroupReclaimDiagnostics) GetDumpCookies() uint64 {
	if x != nil {
		return x.DumpCookies
	}
	return 0
}

func (x *EBPFCgroupReclaimDiagnostics) GetNamespaceTimeNS() uint64 {
	if x != nil {
		return x.NamespaceTimeNS
	}
	return 0
}

func (x *EBPFCgroupReclaimDiagnostics) GetDumpTimeNS() uint64 {
	if x != nil {
		return x.DumpTimeNS
	}
	return 0
}

func (x *EBPFCgroupReclaimDiagnostics) GetBackend() string {
	if x != nil {
		return x.Backend
	}
	return ""
}

func (x *EBPFCgroupReclaimDiagnostics) GetFallbackReason() string {
	if x != nil {
		return x.FallbackReason
	}
	return ""
}

func (x *EBPFCgroupReclaimDiagnostics) GetReconcileIntervalNS() int64 {
	if x != nil {
		return x.ReconcileIntervalNS
	}
	return 0
}

func (x *EBPFCgroupReclaimDiagnostics) GetDestroyEvents() uint64 {
	if x != nil {
		return x.DestroyEvents
	}
	return 0
}

func (x *EBPFCgroupReclaimDiagnostics) GetDestroyReclaimed() uint64 {
	if x != nil {
		return x.DestroyReclaimed
	}
	return 0
}

func (x *EBPFCgroupReclaimDiagnostics) GetDestroyLossIncidents() uint64 {
	if x != nil {
		return x.DestroyLossIncidents
	}
	return 0
}

func (x *EBPFCgroupReclaimDiagnostics) GetDestroyQueueOverflows() uint64 {
	if x != nil {
		return x.DestroyQueueOverflows
	}
	return 0
}

func (x *EBPFCgroupReclaimDiagnostics) GetDestroyReaderFailures() uint64 {
	if x != nil {
		return x.DestroyReaderFailures
	}
	return 0
}

type EBPFPolicyStatus struct {
	state         protoimpl.MessageState      `protogen:"open.v1"`
	Epoch         *EBPFPolicyEpochDiagnostics `protobuf:"bytes,1,opt,name=epoch,proto3" json:"epoch,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *EBPFPolicyStatus) Reset() {
	*x = EBPFPolicyStatus{}
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[19]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *EBPFPolicyStatus) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*EBPFPolicyStatus) ProtoMessage() {}

func (x *EBPFPolicyStatus) ProtoReflect() protoreflect.Message {
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[19]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

// Deprecated: Use EBPFPolicyStatus.ProtoReflect.Descriptor instead.
func (*EBPFPolicyStatus) Descriptor() ([]byte, []int) {
	return file_daemon_ebpf_diagnostics_proto_rawDescGZIP(), []int{19}
}

func (x *EBPFPolicyStatus) GetEpoch() *EBPFPolicyEpochDiagnostics {
	if x != nil {
		return x.Epoch
	}
	return nil
}

type EBPFCounterSample struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Source        string                 `protobuf:"bytes,1,opt,name=source,proto3" json:"source,omitempty"`
	Available     bool                   `protobuf:"varint,2,opt,name=available,proto3" json:"available,omitempty"`
	ObservedAt    int64                  `protobuf:"varint,3,opt,name=observedAt,proto3" json:"observedAt,omitempty"`
	Error         string                 `protobuf:"bytes,4,opt,name=error,proto3" json:"error,omitempty"`
	InstanceID    string                 `protobuf:"bytes,5,opt,name=instanceID,proto3" json:"instanceID,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *EBPFCounterSample) Reset() {
	*x = EBPFCounterSample{}
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[20]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *EBPFCounterSample) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*EBPFCounterSample) ProtoMessage() {}

func (x *EBPFCounterSample) ProtoReflect() protoreflect.Message {
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[20]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

// Deprecated: Use EBPFCounterSample.ProtoReflect.Descriptor instead.
func (*EBPFCounterSample) Descriptor() ([]byte, []int) {
	return file_daemon_ebpf_diagnostics_proto_rawDescGZIP(), []int{20}
}

func (x *EBPFCounterSample) GetSource() string {
	if x != nil {
		return x.Source
	}
	return ""
}

func (x *EBPFCounterSample) GetAvailable() bool {
	if x != nil {
		return x.Available
	}
	return false
}

func (x *EBPFCounterSample) GetObservedAt() int64 {
	if x != nil {
		return x.ObservedAt
	}
	return 0
}

func (x *EBPFCounterSample) GetError() string {
	if x != nil {
		return x.Error
	}
	return ""
}

func (x *EBPFCounterSample) GetInstanceID() string {
	if x != nil {
		return x.InstanceID
	}
	return ""
}

type EBPFAttachmentDiagnostics struct {
	state          protoimpl.MessageState           `protogen:"open.v1"`
	InterfaceName  string                           `protobuf:"bytes,1,opt,name=interfaceName,proto3" json:"interfaceName,omitempty"`
	InterfaceIndex int32                            `protobuf:"varint,2,opt,name=interfaceIndex,proto3" json:"interfaceIndex,omitempty"`
	Role           string                           `protobuf:"bytes,3,opt,name=role,proto3" json:"role,omitempty"`
	Framing        string                           `protobuf:"bytes,4,opt,name=framing,proto3" json:"framing,omitempty"`
	Mechanism      string                           `protobuf:"bytes,5,opt,name=mechanism,proto3" json:"mechanism,omitempty"`
	IcmpEchoReply  bool                             `protobuf:"varint,6,opt,name=icmpEchoReply,proto3" json:"icmpEchoReply,omitempty"`
	Slot           int32                            `protobuf:"varint,7,opt,name=slot,proto3" json:"slot,omitempty"`
	Selections     map[string]*EBPFBackendSelection `protobuf:"bytes,8,rep,name=selections,proto3" json:"selections,omitempty" protobuf_key:"bytes,1,opt,name=key" protobuf_val:"bytes,2,opt,name=value"`
	unknownFields  protoimpl.UnknownFields
	sizeCache      protoimpl.SizeCache
}

func (x *EBPFAttachmentDiagnostics) Reset() {
	*x = EBPFAttachmentDiagnostics{}
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[21]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *EBPFAttachmentDiagnostics) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*EBPFAttachmentDiagnostics) ProtoMessage() {}

func (x *EBPFAttachmentDiagnostics) ProtoReflect() protoreflect.Message {
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[21]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

// Deprecated: Use EBPFAttachmentDiagnostics.ProtoReflect.Descriptor instead.
func (*EBPFAttachmentDiagnostics) Descriptor() ([]byte, []int) {
	return file_daemon_ebpf_diagnostics_proto_rawDescGZIP(), []int{21}
}

func (x *EBPFAttachmentDiagnostics) GetInterfaceName() string {
	if x != nil {
		return x.InterfaceName
	}
	return ""
}

func (x *EBPFAttachmentDiagnostics) GetInterfaceIndex() int32 {
	if x != nil {
		return x.InterfaceIndex
	}
	return 0
}

func (x *EBPFAttachmentDiagnostics) GetRole() string {
	if x != nil {
		return x.Role
	}
	return ""
}

func (x *EBPFAttachmentDiagnostics) GetFraming() string {
	if x != nil {
		return x.Framing
	}
	return ""
}

func (x *EBPFAttachmentDiagnostics) GetMechanism() string {
	if x != nil {
		return x.Mechanism
	}
	return ""
}

func (x *EBPFAttachmentDiagnostics) GetIcmpEchoReply() bool {
	if x != nil {
		return x.IcmpEchoReply
	}
	return false
}

func (x *EBPFAttachmentDiagnostics) GetSlot() int32 {
	if x != nil {
		return x.Slot
	}
	return 0
}

func (x *EBPFAttachmentDiagnostics) GetSelections() map[string]*EBPFBackendSelection {
	if x != nil {
		return x.Selections
	}
	return nil
}

type EBPFBypassRuleSetBackendState struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Version       uint64                 `protobuf:"varint,1,opt,name=version,proto3" json:"version,omitempty"`
	Known         bool                   `protobuf:"varint,2,opt,name=known,proto3" json:"known,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *EBPFBypassRuleSetBackendState) Reset() {
	*x = EBPFBypassRuleSetBackendState{}
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[22]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *EBPFBypassRuleSetBackendState) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*EBPFBypassRuleSetBackendState) ProtoMessage() {}

func (x *EBPFBypassRuleSetBackendState) ProtoReflect() protoreflect.Message {
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[22]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

// Deprecated: Use EBPFBypassRuleSetBackendState.ProtoReflect.Descriptor instead.
func (*EBPFBypassRuleSetBackendState) Descriptor() ([]byte, []int) {
	return file_daemon_ebpf_diagnostics_proto_rawDescGZIP(), []int{22}
}

func (x *EBPFBypassRuleSetBackendState) GetVersion() uint64 {
	if x != nil {
		return x.Version
	}
	return 0
}

func (x *EBPFBypassRuleSetBackendState) GetKnown() bool {
	if x != nil {
		return x.Known
	}
	return false
}

type EBPFBypassRuleSetDiagnostics struct {
	state                 protoimpl.MessageState                    `protogen:"open.v1"`
	Consistent            bool                                      `protobuf:"varint,1,opt,name=consistent,proto3" json:"consistent,omitempty"`
	Pending               bool                                      `protobuf:"varint,2,opt,name=pending,proto3" json:"pending,omitempty"`
	PolicyVersion         uint64                                    `protobuf:"varint,3,opt,name=policyVersion,proto3" json:"policyVersion,omitempty"`
	ExpectedPolicyVersion uint64                                    `protobuf:"varint,4,opt,name=expectedPolicyVersion,proto3" json:"expectedPolicyVersion,omitempty"`
	RetryCount            uint64                                    `protobuf:"varint,5,opt,name=retryCount,proto3" json:"retryCount,omitempty"`
	BackendState          map[string]*EBPFBypassRuleSetBackendState `protobuf:"bytes,6,rep,name=backendState,proto3" json:"backendState,omitempty" protobuf_key:"bytes,1,opt,name=key" protobuf_val:"bytes,2,opt,name=value"`
	unknownFields         protoimpl.UnknownFields
	sizeCache             protoimpl.SizeCache
}

func (x *EBPFBypassRuleSetDiagnostics) Reset() {
	*x = EBPFBypassRuleSetDiagnostics{}
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[23]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *EBPFBypassRuleSetDiagnostics) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*EBPFBypassRuleSetDiagnostics) ProtoMessage() {}

func (x *EBPFBypassRuleSetDiagnostics) ProtoReflect() protoreflect.Message {
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[23]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

// Deprecated: Use EBPFBypassRuleSetDiagnostics.ProtoReflect.Descriptor instead.
func (*EBPFBypassRuleSetDiagnostics) Descriptor() ([]byte, []int) {
	return file_daemon_ebpf_diagnostics_proto_rawDescGZIP(), []int{23}
}

func (x *EBPFBypassRuleSetDiagnostics) GetConsistent() bool {
	if x != nil {
		return x.Consistent
	}
	return false
}

func (x *EBPFBypassRuleSetDiagnostics) GetPending() bool {
	if x != nil {
		return x.Pending
	}
	return false
}

func (x *EBPFBypassRuleSetDiagnostics) GetPolicyVersion() uint64 {
	if x != nil {
		return x.PolicyVersion
	}
	return 0
}

func (x *EBPFBypassRuleSetDiagnostics) GetExpectedPolicyVersion() uint64 {
	if x != nil {
		return x.ExpectedPolicyVersion
	}
	return 0
}

func (x *EBPFBypassRuleSetDiagnostics) GetRetryCount() uint64 {
	if x != nil {
		return x.RetryCount
	}
	return 0
}

func (x *EBPFBypassRuleSetDiagnostics) GetBackendState() map[string]*EBPFBypassRuleSetBackendState {
	if x != nil {
		return x.BackendState
	}
	return nil
}

type EBPFUDPReplySocketDiagnostics struct {
	state            protoimpl.MessageState `protogen:"open.v1"`
	Count            int64                  `protobuf:"varint,1,opt,name=count,proto3" json:"count,omitempty"`
	Peak             int64                  `protobuf:"varint,2,opt,name=peak,proto3" json:"peak,omitempty"`
	Evicted          int64                  `protobuf:"varint,3,opt,name=evicted,proto3" json:"evicted,omitempty"`
	CapacityRejected int64                  `protobuf:"varint,4,opt,name=capacityRejected,proto3" json:"capacityRejected,omitempty"`
	unknownFields    protoimpl.UnknownFields
	sizeCache        protoimpl.SizeCache
}

func (x *EBPFUDPReplySocketDiagnostics) Reset() {
	*x = EBPFUDPReplySocketDiagnostics{}
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[24]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *EBPFUDPReplySocketDiagnostics) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*EBPFUDPReplySocketDiagnostics) ProtoMessage() {}

func (x *EBPFUDPReplySocketDiagnostics) ProtoReflect() protoreflect.Message {
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[24]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

// Deprecated: Use EBPFUDPReplySocketDiagnostics.ProtoReflect.Descriptor instead.
func (*EBPFUDPReplySocketDiagnostics) Descriptor() ([]byte, []int) {
	return file_daemon_ebpf_diagnostics_proto_rawDescGZIP(), []int{24}
}

func (x *EBPFUDPReplySocketDiagnostics) GetCount() int64 {
	if x != nil {
		return x.Count
	}
	return 0
}

func (x *EBPFUDPReplySocketDiagnostics) GetPeak() int64 {
	if x != nil {
		return x.Peak
	}
	return 0
}

func (x *EBPFUDPReplySocketDiagnostics) GetEvicted() int64 {
	if x != nil {
		return x.Evicted
	}
	return 0
}

func (x *EBPFUDPReplySocketDiagnostics) GetCapacityRejected() int64 {
	if x != nil {
		return x.CapacityRejected
	}
	return 0
}

type EBPFCounters struct {
	state                         protoimpl.MessageState `protogen:"open.v1"`
	AssignmentLookupFailures      uint64                 `protobuf:"varint,1,opt,name=assignmentLookupFailures,proto3" json:"assignmentLookupFailures,omitempty"`
	TcSocketLookupFailures        uint64                 `protobuf:"varint,2,opt,name=tcSocketLookupFailures,proto3" json:"tcSocketLookupFailures,omitempty"`
	TcSKAssignFailures            uint64                 `protobuf:"varint,3,opt,name=tcSKAssignFailures,proto3" json:"tcSKAssignFailures,omitempty"`
	TcAssignmentUpdateFailures    uint64                 `protobuf:"varint,4,opt,name=tcAssignmentUpdateFailures,proto3" json:"tcAssignmentUpdateFailures,omitempty"`
	TcLocalFragmentPasses         uint64                 `protobuf:"varint,5,opt,name=tcLocalFragmentPasses,proto3" json:"tcLocalFragmentPasses,omitempty"`
	TcSharedFragmentPasses        uint64                 `protobuf:"varint,6,opt,name=tcSharedFragmentPasses,proto3" json:"tcSharedFragmentPasses,omitempty"`
	TokenReservationFailures      uint64                 `protobuf:"varint,7,opt,name=tokenReservationFailures,proto3" json:"tokenReservationFailures,omitempty"`
	RewriteFailures               uint64                 `protobuf:"varint,8,opt,name=rewriteFailures,proto3" json:"rewriteFailures,omitempty"`
	SharedIngressFragmentPasses   uint64                 `protobuf:"varint,11,opt,name=sharedIngressFragmentPasses,proto3" json:"sharedIngressFragmentPasses,omitempty"`
	SharedEgressFragmentPasses    uint64                 `protobuf:"varint,12,opt,name=sharedEgressFragmentPasses,proto3" json:"sharedEgressFragmentPasses,omitempty"`
	SharedReconcileFailures       uint64                 `protobuf:"varint,13,opt,name=sharedReconcileFailures,proto3" json:"sharedReconcileFailures,omitempty"`
	RecoveryAttempts              uint64                 `protobuf:"varint,14,opt,name=recoveryAttempts,proto3" json:"recoveryAttempts,omitempty"`
	RecoverySuccesses             uint64                 `protobuf:"varint,15,opt,name=recoverySuccesses,proto3" json:"recoverySuccesses,omitempty"`
	RecoveryFailures              uint64                 `protobuf:"varint,16,opt,name=recoveryFailures,proto3" json:"recoveryFailures,omitempty"`
	FakeIPICMPReplies             uint64                 `protobuf:"varint,17,opt,name=fakeIPICMPReplies,proto3" json:"fakeIPICMPReplies,omitempty"`
	FakeIPICMPPassThrough         uint64                 `protobuf:"varint,18,opt,name=fakeIPICMPPassThrough,proto3" json:"fakeIPICMPPassThrough,omitempty"`
	FakeIPICMPRewriteFailureDrops uint64                 `protobuf:"varint,19,opt,name=fakeIPICMPRewriteFailureDrops,proto3" json:"fakeIPICMPRewriteFailureDrops,omitempty"`
	TcReturnUpdateFailures        uint64                 `protobuf:"varint,20,opt,name=tcReturnUpdateFailures,proto3" json:"tcReturnUpdateFailures,omitempty"`
	TcReturnConflicts             uint64                 `protobuf:"varint,21,opt,name=tcReturnConflicts,proto3" json:"tcReturnConflicts,omitempty"`
	TcReturnLookupFailures        uint64                 `protobuf:"varint,22,opt,name=tcReturnLookupFailures,proto3" json:"tcReturnLookupFailures,omitempty"`
	TcReturnFlowMissing           uint64                 `protobuf:"varint,23,opt,name=tcReturnFlowMissing,proto3" json:"tcReturnFlowMissing,omitempty"`
	TcReturnGenerationMismatch    uint64                 `protobuf:"varint,24,opt,name=tcReturnGenerationMismatch,proto3" json:"tcReturnGenerationMismatch,omitempty"`
	TcReturnFragmentMissing       uint64                 `protobuf:"varint,25,opt,name=tcReturnFragmentMissing,proto3" json:"tcReturnFragmentMissing,omitempty"`
	TcReturnFragmentExpired       uint64                 `protobuf:"varint,26,opt,name=tcReturnFragmentExpired,proto3" json:"tcReturnFragmentExpired,omitempty"`
	ProcessOwnerUpdateFailures    uint64                 `protobuf:"varint,27,opt,name=processOwnerUpdateFailures,proto3" json:"processOwnerUpdateFailures,omitempty"`
	ProcessMetadataUpdateFailures uint64                 `protobuf:"varint,28,opt,name=processMetadataUpdateFailures,proto3" json:"processMetadataUpdateFailures,omitempty"`
	AssignmentLookupMissing       uint64                 `protobuf:"varint,29,opt,name=assignmentLookupMissing,proto3" json:"assignmentLookupMissing,omitempty"`
	AssignmentLookupStale         uint64                 `protobuf:"varint,30,opt,name=assignmentLookupStale,proto3" json:"assignmentLookupStale,omitempty"`
	unknownFields                 protoimpl.UnknownFields
	sizeCache                     protoimpl.SizeCache
}

func (x *EBPFCounters) Reset() {
	*x = EBPFCounters{}
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[25]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *EBPFCounters) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*EBPFCounters) ProtoMessage() {}

func (x *EBPFCounters) ProtoReflect() protoreflect.Message {
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[25]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

// Deprecated: Use EBPFCounters.ProtoReflect.Descriptor instead.
func (*EBPFCounters) Descriptor() ([]byte, []int) {
	return file_daemon_ebpf_diagnostics_proto_rawDescGZIP(), []int{25}
}

func (x *EBPFCounters) GetAssignmentLookupFailures() uint64 {
	if x != nil {
		return x.AssignmentLookupFailures
	}
	return 0
}

func (x *EBPFCounters) GetTcSocketLookupFailures() uint64 {
	if x != nil {
		return x.TcSocketLookupFailures
	}
	return 0
}

func (x *EBPFCounters) GetTcSKAssignFailures() uint64 {
	if x != nil {
		return x.TcSKAssignFailures
	}
	return 0
}

func (x *EBPFCounters) GetTcAssignmentUpdateFailures() uint64 {
	if x != nil {
		return x.TcAssignmentUpdateFailures
	}
	return 0
}

func (x *EBPFCounters) GetTcLocalFragmentPasses() uint64 {
	if x != nil {
		return x.TcLocalFragmentPasses
	}
	return 0
}

func (x *EBPFCounters) GetTcSharedFragmentPasses() uint64 {
	if x != nil {
		return x.TcSharedFragmentPasses
	}
	return 0
}

func (x *EBPFCounters) GetTokenReservationFailures() uint64 {
	if x != nil {
		return x.TokenReservationFailures
	}
	return 0
}

func (x *EBPFCounters) GetRewriteFailures() uint64 {
	if x != nil {
		return x.RewriteFailures
	}
	return 0
}

func (x *EBPFCounters) GetSharedIngressFragmentPasses() uint64 {
	if x != nil {
		return x.SharedIngressFragmentPasses
	}
	return 0
}

func (x *EBPFCounters) GetSharedEgressFragmentPasses() uint64 {
	if x != nil {
		return x.SharedEgressFragmentPasses
	}
	return 0
}

func (x *EBPFCounters) GetSharedReconcileFailures() uint64 {
	if x != nil {
		return x.SharedReconcileFailures
	}
	return 0
}

func (x *EBPFCounters) GetRecoveryAttempts() uint64 {
	if x != nil {
		return x.RecoveryAttempts
	}
	return 0
}

func (x *EBPFCounters) GetRecoverySuccesses() uint64 {
	if x != nil {
		return x.RecoverySuccesses
	}
	return 0
}

func (x *EBPFCounters) GetRecoveryFailures() uint64 {
	if x != nil {
		return x.RecoveryFailures
	}
	return 0
}

func (x *EBPFCounters) GetFakeIPICMPReplies() uint64 {
	if x != nil {
		return x.FakeIPICMPReplies
	}
	return 0
}

func (x *EBPFCounters) GetFakeIPICMPPassThrough() uint64 {
	if x != nil {
		return x.FakeIPICMPPassThrough
	}
	return 0
}

func (x *EBPFCounters) GetFakeIPICMPRewriteFailureDrops() uint64 {
	if x != nil {
		return x.FakeIPICMPRewriteFailureDrops
	}
	return 0
}

func (x *EBPFCounters) GetTcReturnUpdateFailures() uint64 {
	if x != nil {
		return x.TcReturnUpdateFailures
	}
	return 0
}

func (x *EBPFCounters) GetTcReturnConflicts() uint64 {
	if x != nil {
		return x.TcReturnConflicts
	}
	return 0
}

func (x *EBPFCounters) GetTcReturnLookupFailures() uint64 {
	if x != nil {
		return x.TcReturnLookupFailures
	}
	return 0
}

func (x *EBPFCounters) GetTcReturnFlowMissing() uint64 {
	if x != nil {
		return x.TcReturnFlowMissing
	}
	return 0
}

func (x *EBPFCounters) GetTcReturnGenerationMismatch() uint64 {
	if x != nil {
		return x.TcReturnGenerationMismatch
	}
	return 0
}

func (x *EBPFCounters) GetTcReturnFragmentMissing() uint64 {
	if x != nil {
		return x.TcReturnFragmentMissing
	}
	return 0
}

func (x *EBPFCounters) GetTcReturnFragmentExpired() uint64 {
	if x != nil {
		return x.TcReturnFragmentExpired
	}
	return 0
}

func (x *EBPFCounters) GetProcessOwnerUpdateFailures() uint64 {
	if x != nil {
		return x.ProcessOwnerUpdateFailures
	}
	return 0
}

func (x *EBPFCounters) GetProcessMetadataUpdateFailures() uint64 {
	if x != nil {
		return x.ProcessMetadataUpdateFailures
	}
	return 0
}

func (x *EBPFCounters) GetAssignmentLookupMissing() uint64 {
	if x != nil {
		return x.AssignmentLookupMissing
	}
	return 0
}

func (x *EBPFCounters) GetAssignmentLookupStale() uint64 {
	if x != nil {
		return x.AssignmentLookupStale
	}
	return 0
}

type EBPFUDPNATDiagnostics struct {
	state                          protoimpl.MessageState `protogen:"open.v1"`
	ActiveSessions                 int64                  `protobuf:"varint,1,opt,name=activeSessions,proto3" json:"activeSessions,omitempty"`
	CreatedSessions                uint64                 `protobuf:"varint,2,opt,name=createdSessions,proto3" json:"createdSessions,omitempty"`
	CapacityEvictions              uint64                 `protobuf:"varint,3,opt,name=capacityEvictions,proto3" json:"capacityEvictions,omitempty"`
	QueueDrops                     uint64                 `protobuf:"varint,4,opt,name=queueDrops,proto3" json:"queueDrops,omitempty"`
	SocketReleaseEvents            uint64                 `protobuf:"varint,5,opt,name=socketReleaseEvents,proto3" json:"socketReleaseEvents,omitempty"`
	SocketReleaseMatched           uint64                 `protobuf:"varint,6,opt,name=socketReleaseMatched,proto3" json:"socketReleaseMatched,omitempty"`
	PendingReleaseCapacityRejected uint64                 `protobuf:"varint,7,opt,name=pendingReleaseCapacityRejected,proto3" json:"pendingReleaseCapacityRejected,omitempty"`
	RedirectAdmissionFailures      uint64                 `protobuf:"varint,9,opt,name=redirectAdmissionFailures,proto3" json:"redirectAdmissionFailures,omitempty"`
	UdpTokenAdmissionFailures      uint64                 `protobuf:"varint,10,opt,name=udpTokenAdmissionFailures,proto3" json:"udpTokenAdmissionFailures,omitempty"`
	UdpTokenReverseFailures        uint64                 `protobuf:"varint,11,opt,name=udpTokenReverseFailures,proto3" json:"udpTokenReverseFailures,omitempty"`
	UdpPeerAdmissionFailures       uint64                 `protobuf:"varint,12,opt,name=udpPeerAdmissionFailures,proto3" json:"udpPeerAdmissionFailures,omitempty"`
	TcpPeerAdmissionFailures       uint64                 `protobuf:"varint,13,opt,name=tcpPeerAdmissionFailures,proto3" json:"tcpPeerAdmissionFailures,omitempty"`
	UdpRecoveryAdmissionFailures   uint64                 `protobuf:"varint,14,opt,name=udpRecoveryAdmissionFailures,proto3" json:"udpRecoveryAdmissionFailures,omitempty"`
	SendBusyDrops                  uint64                 `protobuf:"varint,15,opt,name=sendBusyDrops,proto3" json:"sendBusyDrops,omitempty"`
	SendTooLargeDrops              uint64                 `protobuf:"varint,16,opt,name=sendTooLargeDrops,proto3" json:"sendTooLargeDrops,omitempty"`
	QueueDepth                     int64                  `protobuf:"varint,17,opt,name=queueDepth,proto3" json:"queueDepth,omitempty"`
	QueueCapacity                  int64                  `protobuf:"varint,18,opt,name=queueCapacity,proto3" json:"queueCapacity,omitempty"`
	WriteCalls                     uint64                 `protobuf:"varint,19,opt,name=writeCalls,proto3" json:"writeCalls,omitempty"`
	WriteBatches                   uint64                 `protobuf:"varint,20,opt,name=writeBatches,proto3" json:"writeBatches,omitempty"`
	WritePackets                   uint64                 `protobuf:"varint,21,opt,name=writePackets,proto3" json:"writePackets,omitempty"`
	QueueBytes                     int64                  `protobuf:"varint,22,opt,name=queueBytes,proto3" json:"queueBytes,omitempty"`
	QueueByteCapacity              int64                  `protobuf:"varint,23,opt,name=queueByteCapacity,proto3" json:"queueByteCapacity,omitempty"`
	ReplyRejectedDrops             uint64                 `protobuf:"varint,24,opt,name=replyRejectedDrops,proto3" json:"replyRejectedDrops,omitempty"`
	unknownFields                  protoimpl.UnknownFields
	sizeCache                      protoimpl.SizeCache
}

func (x *EBPFUDPNATDiagnostics) Reset() {
	*x = EBPFUDPNATDiagnostics{}
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[26]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *EBPFUDPNATDiagnostics) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*EBPFUDPNATDiagnostics) ProtoMessage() {}

func (x *EBPFUDPNATDiagnostics) ProtoReflect() protoreflect.Message {
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[26]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

// Deprecated: Use EBPFUDPNATDiagnostics.ProtoReflect.Descriptor instead.
func (*EBPFUDPNATDiagnostics) Descriptor() ([]byte, []int) {
	return file_daemon_ebpf_diagnostics_proto_rawDescGZIP(), []int{26}
}

func (x *EBPFUDPNATDiagnostics) GetActiveSessions() int64 {
	if x != nil {
		return x.ActiveSessions
	}
	return 0
}

func (x *EBPFUDPNATDiagnostics) GetCreatedSessions() uint64 {
	if x != nil {
		return x.CreatedSessions
	}
	return 0
}

func (x *EBPFUDPNATDiagnostics) GetCapacityEvictions() uint64 {
	if x != nil {
		return x.CapacityEvictions
	}
	return 0
}

func (x *EBPFUDPNATDiagnostics) GetQueueDrops() uint64 {
	if x != nil {
		return x.QueueDrops
	}
	return 0
}

func (x *EBPFUDPNATDiagnostics) GetSocketReleaseEvents() uint64 {
	if x != nil {
		return x.SocketReleaseEvents
	}
	return 0
}

func (x *EBPFUDPNATDiagnostics) GetSocketReleaseMatched() uint64 {
	if x != nil {
		return x.SocketReleaseMatched
	}
	return 0
}

func (x *EBPFUDPNATDiagnostics) GetPendingReleaseCapacityRejected() uint64 {
	if x != nil {
		return x.PendingReleaseCapacityRejected
	}
	return 0
}

func (x *EBPFUDPNATDiagnostics) GetRedirectAdmissionFailures() uint64 {
	if x != nil {
		return x.RedirectAdmissionFailures
	}
	return 0
}

func (x *EBPFUDPNATDiagnostics) GetUdpTokenAdmissionFailures() uint64 {
	if x != nil {
		return x.UdpTokenAdmissionFailures
	}
	return 0
}

func (x *EBPFUDPNATDiagnostics) GetUdpTokenReverseFailures() uint64 {
	if x != nil {
		return x.UdpTokenReverseFailures
	}
	return 0
}

func (x *EBPFUDPNATDiagnostics) GetUdpPeerAdmissionFailures() uint64 {
	if x != nil {
		return x.UdpPeerAdmissionFailures
	}
	return 0
}

func (x *EBPFUDPNATDiagnostics) GetTcpPeerAdmissionFailures() uint64 {
	if x != nil {
		return x.TcpPeerAdmissionFailures
	}
	return 0
}

func (x *EBPFUDPNATDiagnostics) GetUdpRecoveryAdmissionFailures() uint64 {
	if x != nil {
		return x.UdpRecoveryAdmissionFailures
	}
	return 0
}

func (x *EBPFUDPNATDiagnostics) GetSendBusyDrops() uint64 {
	if x != nil {
		return x.SendBusyDrops
	}
	return 0
}

func (x *EBPFUDPNATDiagnostics) GetSendTooLargeDrops() uint64 {
	if x != nil {
		return x.SendTooLargeDrops
	}
	return 0
}

func (x *EBPFUDPNATDiagnostics) GetQueueDepth() int64 {
	if x != nil {
		return x.QueueDepth
	}
	return 0
}

func (x *EBPFUDPNATDiagnostics) GetQueueCapacity() int64 {
	if x != nil {
		return x.QueueCapacity
	}
	return 0
}

func (x *EBPFUDPNATDiagnostics) GetWriteCalls() uint64 {
	if x != nil {
		return x.WriteCalls
	}
	return 0
}

func (x *EBPFUDPNATDiagnostics) GetWriteBatches() uint64 {
	if x != nil {
		return x.WriteBatches
	}
	return 0
}

func (x *EBPFUDPNATDiagnostics) GetWritePackets() uint64 {
	if x != nil {
		return x.WritePackets
	}
	return 0
}

func (x *EBPFUDPNATDiagnostics) GetQueueBytes() int64 {
	if x != nil {
		return x.QueueBytes
	}
	return 0
}

func (x *EBPFUDPNATDiagnostics) GetQueueByteCapacity() int64 {
	if x != nil {
		return x.QueueByteCapacity
	}
	return 0
}

func (x *EBPFUDPNATDiagnostics) GetReplyRejectedDrops() uint64 {
	if x != nil {
		return x.ReplyRejectedDrops
	}
	return 0
}

type EBPFPolicyEpochDiagnostics struct {
	state           protoimpl.MessageState `protogen:"open.v1"`
	LocalConfirmed  uint64                 `protobuf:"varint,1,opt,name=localConfirmed,proto3" json:"localConfirmed,omitempty"`
	LocalExpected   uint64                 `protobuf:"varint,2,opt,name=localExpected,proto3" json:"localExpected,omitempty"`
	SharedConfirmed uint64                 `protobuf:"varint,3,opt,name=sharedConfirmed,proto3" json:"sharedConfirmed,omitempty"`
	SharedExpected  uint64                 `protobuf:"varint,4,opt,name=sharedExpected,proto3" json:"sharedExpected,omitempty"`
	Converged       bool                   `protobuf:"varint,5,opt,name=converged,proto3" json:"converged,omitempty"`
	unknownFields   protoimpl.UnknownFields
	sizeCache       protoimpl.SizeCache
}

func (x *EBPFPolicyEpochDiagnostics) Reset() {
	*x = EBPFPolicyEpochDiagnostics{}
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[27]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *EBPFPolicyEpochDiagnostics) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*EBPFPolicyEpochDiagnostics) ProtoMessage() {}

func (x *EBPFPolicyEpochDiagnostics) ProtoReflect() protoreflect.Message {
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[27]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

// Deprecated: Use EBPFPolicyEpochDiagnostics.ProtoReflect.Descriptor instead.
func (*EBPFPolicyEpochDiagnostics) Descriptor() ([]byte, []int) {
	return file_daemon_ebpf_diagnostics_proto_rawDescGZIP(), []int{27}
}

func (x *EBPFPolicyEpochDiagnostics) GetLocalConfirmed() uint64 {
	if x != nil {
		return x.LocalConfirmed
	}
	return 0
}

func (x *EBPFPolicyEpochDiagnostics) GetLocalExpected() uint64 {
	if x != nil {
		return x.LocalExpected
	}
	return 0
}

func (x *EBPFPolicyEpochDiagnostics) GetSharedConfirmed() uint64 {
	if x != nil {
		return x.SharedConfirmed
	}
	return 0
}

func (x *EBPFPolicyEpochDiagnostics) GetSharedExpected() uint64 {
	if x != nil {
		return x.SharedExpected
	}
	return 0
}

func (x *EBPFPolicyEpochDiagnostics) GetConverged() bool {
	if x != nil {
		return x.Converged
	}
	return false
}

type EBPFUDPReceiveDiagnostics struct {
	state            protoimpl.MessageState `protogen:"open.v1"`
	Listener         string                 `protobuf:"bytes,1,opt,name=listener,proto3" json:"listener,omitempty"`
	GroEnabled       bool                   `protobuf:"varint,2,opt,name=groEnabled,proto3" json:"groEnabled,omitempty"`
	ReadBuffer       int64                  `protobuf:"varint,3,opt,name=readBuffer,proto3" json:"readBuffer,omitempty"`
	KernelDrops      uint64                 `protobuf:"varint,4,opt,name=kernelDrops,proto3" json:"kernelDrops,omitempty"`
	ReadBatches      uint64                 `protobuf:"varint,5,opt,name=readBatches,proto3" json:"readBatches,omitempty"`
	FullBatches      uint64                 `protobuf:"varint,6,opt,name=fullBatches,proto3" json:"fullBatches,omitempty"`
	ReceivedMessages uint64                 `protobuf:"varint,7,opt,name=receivedMessages,proto3" json:"receivedMessages,omitempty"`
	Datagrams        uint64                 `protobuf:"varint,8,opt,name=datagrams,proto3" json:"datagrams,omitempty"`
	GroPackets       uint64                 `protobuf:"varint,9,opt,name=groPackets,proto3" json:"groPackets,omitempty"`
	GroSegments      uint64                 `protobuf:"varint,10,opt,name=groSegments,proto3" json:"groSegments,omitempty"`
	Truncated        uint64                 `protobuf:"varint,11,opt,name=truncated,proto3" json:"truncated,omitempty"`
	BatchSize        int64                  `protobuf:"varint,12,opt,name=batchSize,proto3" json:"batchSize,omitempty"`
	MaxBatch         uint64                 `protobuf:"varint,13,opt,name=maxBatch,proto3" json:"maxBatch,omitempty"`
	PartialBatches   uint64                 `protobuf:"varint,14,opt,name=partialBatches,proto3" json:"partialBatches,omitempty"`
	unknownFields    protoimpl.UnknownFields
	sizeCache        protoimpl.SizeCache
}

func (x *EBPFUDPReceiveDiagnostics) Reset() {
	*x = EBPFUDPReceiveDiagnostics{}
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[28]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}

func (x *EBPFUDPReceiveDiagnostics) String() string {
	return protoimpl.X.MessageStringOf(x)
}

func (*EBPFUDPReceiveDiagnostics) ProtoMessage() {}

func (x *EBPFUDPReceiveDiagnostics) ProtoReflect() protoreflect.Message {
	mi := &file_daemon_ebpf_diagnostics_proto_msgTypes[28]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}

// Deprecated: Use EBPFUDPReceiveDiagnostics.ProtoReflect.Descriptor instead.
func (*EBPFUDPReceiveDiagnostics) Descriptor() ([]byte, []int) {
	return file_daemon_ebpf_diagnostics_proto_rawDescGZIP(), []int{28}
}

func (x *EBPFUDPReceiveDiagnostics) GetListener() string {
	if x != nil {
		return x.Listener
	}
	return ""
}

func (x *EBPFUDPReceiveDiagnostics) GetGroEnabled() bool {
	if x != nil {
		return x.GroEnabled
	}
	return false
}

func (x *EBPFUDPReceiveDiagnostics) GetReadBuffer() int64 {
	if x != nil {
		return x.ReadBuffer
	}
	return 0
}

func (x *EBPFUDPReceiveDiagnostics) GetKernelDrops() uint64 {
	if x != nil {
		return x.KernelDrops
	}
	return 0
}

func (x *EBPFUDPReceiveDiagnostics) GetReadBatches() uint64 {
	if x != nil {
		return x.ReadBatches
	}
	return 0
}

func (x *EBPFUDPReceiveDiagnostics) GetFullBatches() uint64 {
	if x != nil {
		return x.FullBatches
	}
	return 0
}

func (x *EBPFUDPReceiveDiagnostics) GetReceivedMessages() uint64 {
	if x != nil {
		return x.ReceivedMessages
	}
	return 0
}

func (x *EBPFUDPReceiveDiagnostics) GetDatagrams() uint64 {
	if x != nil {
		return x.Datagrams
	}
	return 0
}

func (x *EBPFUDPReceiveDiagnostics) GetGroPackets() uint64 {
	if x != nil {
		return x.GroPackets
	}
	return 0
}

func (x *EBPFUDPReceiveDiagnostics) GetGroSegments() uint64 {
	if x != nil {
		return x.GroSegments
	}
	return 0
}

func (x *EBPFUDPReceiveDiagnostics) GetTruncated() uint64 {
	if x != nil {
		return x.Truncated
	}
	return 0
}

func (x *EBPFUDPReceiveDiagnostics) GetBatchSize() int64 {
	if x != nil {
		return x.BatchSize
	}
	return 0
}

func (x *EBPFUDPReceiveDiagnostics) GetMaxBatch() uint64 {
	if x != nil {
		return x.MaxBatch
	}
	return 0
}

func (x *EBPFUDPReceiveDiagnostics) GetPartialBatches() uint64 {
	if x != nil {
		return x.PartialBatches
	}
	return 0
}

var File_daemon_ebpf_diagnostics_proto protoreflect.FileDescriptor

const file_daemon_ebpf_diagnostics_proto_rawDesc = "" +
	"\n" +
	"\x1ddaemon/ebpf_diagnostics.proto\x12\x06daemon\",\n" +
	"\x16EBPFDiagnosticsRequest\x12\x12\n" +
	"\x04deep\x18\x01 \x01(\bR\x04deep\"\xc7\x01\n" +
	"\x17EBPFDiagnosticsResponse\x12:\n" +
	"\binbounds\x18\x01 \x03(\v2\x1e.daemon.EBPFInboundDiagnosticsR\binbounds\x12J\n" +
	"\rkernelRuntime\x18\x02 \x01(\v2$.daemon.EBPFKernelRuntimeDiagnosticsR\rkernelRuntime\x12$\n" +
	"\rschemaVersion\x18\x03 \x01(\x05R\rschemaVersion\"\xe9\x01\n" +
	"\x1cEBPFKernelRuntimeDiagnostics\x12\x1e\n" +
	"\n" +
	"observedAt\x18\x01 \x01(\x03R\n" +
	"observedAt\x12:\n" +
	"\bprograms\x18\x02 \x03(\v2\x1e.daemon.EBPFProgramDiagnosticsR\bprograms\x12$\n" +
	"\rprogramsError\x18\x03 \x01(\tR\rprogramsError\x12G\n" +
	"\fmapOccupancy\x18\x04 \x01(\v2#.daemon.EBPFMapOccupancyDiagnosticsR\fmapOccupancy\"\x84\x01\n" +
	"\x16EBPFProgramDiagnostics\x12\x0e\n" +
	"\x02id\x18\x01 \x01(\rR\x02id\x12\x12\n" +
	"\x04name\x18\x02 \x01(\tR\x04name\x12\x12\n" +
	"\x04type\x18\x03 \x01(\tR\x04type\x12\x1a\n" +
	"\bmapCount\x18\x04 \x01(\x05R\bmapCount\x12\x16\n" +
	"\x06mapIDs\x18\x05 \x03(\rR\x06mapIDs\"{\n" +
	"\x1bEBPFMapOccupancyDiagnostics\x12\x16\n" +
	"\x06status\x18\x01 \x01(\tR\x06status\x12.\n" +
	"\x04maps\x18\x02 \x03(\v2\x1a.daemon.EBPFMapDiagnosticsR\x04maps\x12\x14\n" +
	"\x05error\x18\x03 \x01(\tR\x05error\"\xb5\x05\n" +
	"\x12EBPFMapDiagnostics\x12\x0e\n" +
	"\x02id\x18\x01 \x01(\rR\x02id\x12\x12\n" +
	"\x04name\x18\x02 \x01(\tR\x04name\x12\x12\n" +
	"\x04type\x18\x03 \x01(\tR\x04type\x12\x1e\n" +
	"\n" +
	"maxEntries\x18\x04 \x01(\rR\n" +
	"maxEntries\x12\x18\n" +
	"\akeySize\x18\x05 \x01(\rR\akeySize\x12\x1c\n" +
	"\tvalueSize\x18\x06 \x01(\rR\tvalueSize\x12\x14\n" +
	"\x05flags\x18\a \x01(\rR\x05flags\x12\x18\n" +
	"\aentries\x18\b \x01(\rR\aentries\x12\x1c\n" +
	"\tsupported\x18\t \x01(\bR\tsupported\x12\x14\n" +
	"\x05error\x18\n" +
	" \x01(\tR\x05error\x12\x1a\n" +
	"\bpressure\x18\v \x01(\tR\bpressure\x12\x1a\n" +
	"\bcategory\x18\f \x01(\tR\bcategory\x12$\n" +
	"\roccupancyMode\x18\r \x01(\tR\roccupancyMode\x12\"\n" +
	"\fevictionMode\x18\x0e \x01(\tR\fevictionMode\x12,\n" +
	"\x11admissionCritical\x18\x0f \x01(\bR\x11admissionCritical\x12&\n" +
	"\x0eallocationMode\x18\x10 \x01(\tR\x0eallocationMode\x12(\n" +
	"\x0foccupancyReason\x18\x11 \x01(\tR\x0foccupancyReason\x12A\n" +
	"\x0eentryBreakdown\x18\x12 \x03(\v2\x19.daemon.EBPFMapEntryCountR\x0eentryBreakdown\x124\n" +
	"\bmetadata\x18\x13 \x01(\v2\x18.daemon.EBPFMapSemanticsR\bmetadata\x120\n" +
	"\x13observationFallback\x18\x14 \x01(\tR\x13observationFallback\"\xde\x01\n" +
	"\x10EBPFMapSemantics\x12\x18\n" +
	"\apurpose\x18\x01 \x01(\tR\apurpose\x12\x1c\n" +
	"\tlifecycle\x18\x02 \x01(\tR\tlifecycle\x12\x1e\n" +
	"\n" +
	"observable\x18\x03 \x01(\bR\n" +
	"observable\x12 \n" +
	"\vobservation\x18\x04 \x01(\tR\vobservation\x12&\n" +
	"\x0ewarningPercent\x18\x05 \x01(\rR\x0ewarningPercent\x12(\n" +
	"\x0fcriticalPercent\x18\x06 \x01(\rR\x0fcriticalPercent\"\x95\x02\n" +
	"\x14EBPFBackendSelection\x12\x1c\n" +
	"\trequested\x18\x01 \x01(\tR\trequested\x12\x16\n" +
	"\x06probed\x18\x02 \x01(\tR\x06probed\x12\x1a\n" +
	"\bverified\x18\x03 \x01(\bR\bverified\x12\x1a\n" +
	"\bselected\x18\x04 \x01(\tR\bselected\x12\x14\n" +
	"\x05stage\x18\x05 \x01(\tR\x05stage\x12&\n" +
	"\x0efallbackReason\x18\x06 \x01(\tR\x0efallbackReason\x12Q\n" +
	"\x10fallbackAttempts\x18\a \x03(\v2%.daemon.EBPFSelfBypassFallbackAttemptR\x10fallbackAttempts\"A\n" +
	"\x11EBPFMapEntryCount\x12\x12\n" +
	"\x04kind\x18\x01 \x01(\tR\x04kind\x12\x18\n" +
	"\aentries\x18\x02 \x01(\rR\aentries\"\x83\x01\n" +
	"\x1dEBPFSelfBypassFallbackAttempt\x12\x1c\n" +
	"\tcandidate\x18\x01 \x01(\tR\tcandidate\x12\x14\n" +
	"\x05stage\x18\x02 \x01(\tR\x05stage\x12\x16\n" +
	"\x06reason\x18\x03 \x01(\tR\x06reason\x12\x16\n" +
	"\x06detail\x18\x04 \x01(\tR\x06detail\"\xb7\b\n" +
	"\x16EBPFInboundDiagnostics\x12\x1e\n" +
	"\n" +
	"instanceID\x18m \x01(\tR\n" +
	"instanceID\x12\x1e\n" +
	"\n" +
	"observedAt\x18\x02 \x01(\x03R\n" +
	"observedAt\x12\x10\n" +
	"\x03tag\x18\x03 \x01(\tR\x03tag\x12\x14\n" +
	"\x05state\x18\x04 \x01(\tR\x05state\x121\n" +
	"\x05local\x18o \x01(\v2\x1b.daemon.EBPFPathDiagnosticsR\x05local\x123\n" +
	"\x06shared\x18p \x01(\v2\x1b.daemon.EBPFPathDiagnosticsR\x06shared\x12A\n" +
	"\n" +
	"selfBypass\x18q \x01(\v2!.daemon.EBPFSelfBypassDiagnosticsR\n" +
	"selfBypass\x12$\n" +
	"\x02tc\x18r \x01(\v2\x14.daemon.EBPFTCStatusR\x02tc\x12'\n" +
	"\x03udp\x18s \x01(\v2\x15.daemon.EBPFUDPStatusR\x03udp\x126\n" +
	"\brecovery\x18t \x01(\v2\x1a.daemon.EBPFRecoveryStatusR\brecovery\x120\n" +
	"\x06policy\x18u \x01(\v2\x18.daemon.EBPFPolicyStatusR\x06policy\x12N\n" +
	"\n" +
	"selections\x18v \x03(\v2..daemon.EBPFInboundDiagnostics.SelectionsEntryR\n" +
	"selections\x12(\n" +
	"\x0ffakeIPICMPReply\x18\t \x01(\bR\x0ffakeIPICMPReply\x12\"\n" +
	"\fwaitingRoles\x18< \x03(\tR\fwaitingRoles\x12,\n" +
	"\x11waitingInterfaces\x18= \x03(\tR\x11waitingInterfaces\x12C\n" +
	"\vattachments\x18\n" +
	" \x03(\v2!.daemon.EBPFAttachmentDiagnosticsR\vattachments\x120\n" +
	"\bcounters\x18\x19 \x01(\v2\x14.daemon.EBPFCountersR\bcounters\x12A\n" +
	"\x0ecounterSamples\x18n \x03(\v2\x19.daemon.EBPFCounterSampleR\x0ecounterSamples\x12J\n" +
	"\rkernelRuntime\x18I \x01(\v2$.daemon.EBPFKernelRuntimeDiagnosticsR\rkernelRuntime\x1a[\n" +
	"\x0fSelectionsEntry\x12\x10\n" +
	"\x03key\x18\x01 \x01(\tR\x03key\x122\n" +
	"\x05value\x18\x02 \x01(\v2\x1c.daemon.EBPFBackendSelectionR\x05value:\x028\x01J\x04\b\x01\x10\x02J\x04\b\x05\x10\tJ\x04\b\v\x10\x19J\x04\b\x1a\x10<J\x04\b>\x10IJ\x04\bJ\x10m\"\xc5\x01\n" +
	"\x13EBPFPathDiagnostics\x12\x18\n" +
	"\aenabled\x18\x01 \x01(\bR\aenabled\x12\x1c\n" +
	"\tdataPlane\x18\x02 \x01(\tR\tdataPlane\x12*\n" +
	"\x10cgroupAttachMode\x18\x03 \x01(\tR\x10cgroupAttachMode\x12J\n" +
	"\rbypassRuleSet\x18\x04 \x01(\v2$.daemon.EBPFBypassRuleSetDiagnosticsR\rbypassRuleSet\"\xd3\x04\n" +
	"\x19EBPFSelfBypassDiagnostics\x12\x1a\n" +
	"\bdecision\x18\x01 \x01(\tR\bdecision\x12\x1a\n" +
	"\bproducer\x18\x02 \x01(\tR\bproducer\x12\x1e\n" +
	"\n" +
	"visibility\x18\x03 \x01(\tR\n" +
	"visibility\x12\x18\n" +
	"\acleanup\x18\x04 \x01(\tR\acleanup\x12\x18\n" +
	"\areclaim\x18\x05 \x01(\tR\areclaim\x12\x1e\n" +
	"\n" +
	"attachment\x18\x06 \x01(\tR\n" +
	"attachment\x12&\n" +
	"\x0efallbackReason\x18\a \x01(\tR\x0efallbackReason\x12(\n" +
	"\x0freclaimAttempts\x18\b \x01(\x04R\x0freclaimAttempts\x12*\n" +
	"\x10reclaimedSockets\x18\t \x01(\x04R\x10reclaimedSockets\x12(\n" +
	"\x0freclaimFailures\x18\n" +
	" \x01(\x04R\x0freclaimFailures\x12)\n" +
	"\rreclaimLastAt\x18\v \x01(\x03H\x00R\rreclaimLastAt\x88\x01\x01\x12(\n" +
	"\x0fstorageFailures\x18\f \x01(\x04R\x0fstorageFailures\x12(\n" +
	"\x0fcookieFallbacks\x18\r \x01(\x04R\x0fcookieFallbacks\x12Q\n" +
	"\x10fallbackAttempts\x18\x0e \x03(\v2%.daemon.EBPFSelfBypassFallbackAttemptR\x10fallbackAttemptsB\x10\n" +
	"\x0e_reclaimLastAt\"\xb4\b\n" +
	"\fEBPFTCStatus\x12 \n" +
	"\vbackendMode\x18\x01 \x01(\tR\vbackendMode\x12.\n" +
	"\x12listenerLookupMode\x18\x02 \x01(\tR\x12listenerLookupMode\x12&\n" +
	"\x0eattachmentMode\x18\x03 \x01(\tR\x0eattachmentMode\x12,\n" +
	"\x11deliveryInterface\x18\x04 \x01(\tR\x11deliveryInterface\x126\n" +
	"\x16deliveryInterfaceIndex\x18\x05 \x01(\x05R\x16deliveryInterfaceIndex\x12*\n" +
	"\x10networkNamespace\x18\x06 \x01(\tR\x10networkNamespace\x12 \n" +
	"\vroutingMark\x18\a \x01(\rR\vroutingMark\x12\"\n" +
	"\froutingTable\x18\b \x01(\x05R\froutingTable\x12(\n" +
	"\x0froutingPriority\x18\t \x01(\x05R\x0froutingPriority\x12 \n" +
	"\vroutingSlot\x18\n" +
	" \x01(\x05R\vroutingSlot\x12(\n" +
	"\x0fattachmentCount\x18\v \x01(\x05R\x0fattachmentCount\x126\n" +
	"\x16retiredAttachmentCount\x18\f \x01(\x05R\x16retiredAttachmentCount\x122\n" +
	"\x14retiredDeliveryCount\x18\r \x01(\x05R\x14retiredDeliveryCount\x12(\n" +
	"\x0frequiresRebuild\x18\x0e \x01(\bR\x0frequiresRebuild\x12\"\n" +
	"\fhealthStatus\x18\x0f \x01(\tR\fhealthStatus\x121\n" +
	"\x11lastHealthCheckAt\x18\x10 \x01(\x03H\x00R\x11lastHealthCheckAt\x88\x01\x01\x12-\n" +
	"\x0flastReconcileAt\x18\x11 \x01(\x03H\x01R\x0flastReconcileAt\x88\x01\x01\x12,\n" +
	"\x11networkGeneration\x18\x12 \x01(\x04R\x11networkGeneration\x12>\n" +
	"\n" +
	"assignment\x18\x13 \x01(\v2\x1e.daemon.EBPFTCAssignmentStatusR\n" +
	"assignment\x124\n" +
	"\areturns\x18\x14 \x01(\v2\x1a.daemon.EBPFTCReturnStatusR\areturns\x124\n" +
	"\x15udpListenerLookupMode\x18\x15 \x01(\tR\x15udpListenerLookupMode\x12<\n" +
	"\x19udpListenerLookupFallback\x18\x16 \x01(\tR\x19udpListenerLookupFallbackB\x14\n" +
	"\x12_lastHealthCheckAtB\x12\n" +
	"\x10_lastReconcileAt\"\x93\x04\n" +
	"\x16EBPFTCAssignmentStatus\x12\x1e\n" +
	"\n" +
	"usageKnown\x18\x01 \x01(\bR\n" +
	"usageKnown\x12\x18\n" +
	"\aentries\x18\x02 \x01(\x04R\aentries\x12\x1a\n" +
	"\bcapacity\x18\x03 \x01(\x04R\bcapacity\x12 \n" +
	"\vsampledPeak\x18\x04 \x01(\x04R\vsampledPeak\x12\x1a\n" +
	"\bpressure\x18\x05 \x01(\bR\bpressure\x12\x12\n" +
	"\x04runs\x18\x06 \x01(\x04R\x04runs\x12\x18\n" +
	"\apartial\x18\a \x01(\x04R\apartial\x12\x18\n" +
	"\ascanned\x18\b \x01(\x04R\ascanned\x12\x18\n" +
	"\aremoved\x18\t \x01(\x04R\aremoved\x12\x18\n" +
	"\amissing\x18\n" +
	" \x01(\x04R\amissing\x12\x1e\n" +
	"\n" +
	"superseded\x18\v \x01(\x04R\n" +
	"superseded\x12\x1a\n" +
	"\binFlight\x18\f \x01(\x04R\binFlight\x12\x1a\n" +
	"\bcomplete\x18\r \x01(\bR\bcomplete\x12\x18\n" +
	"\afailure\x18\x0e \x01(\tR\afailure\x12\x1e\n" +
	"\n" +
	"failureMap\x18\x0f \x01(\tR\n" +
	"failureMap\x12\x1b\n" +
	"\x06lastAt\x18\x10 \x01(\x03H\x00R\x06lastAt\x88\x01\x01\x12!\n" +
	"\tpartialAt\x18\x11 \x01(\x03H\x01R\tpartialAt\x88\x01\x01B\t\n" +
	"\a_lastAtB\f\n" +
	"\n" +
	"_partialAt\"\xc0\x01\n" +
	"\x12EBPFTCReturnStatus\x12\x1e\n" +
	"\n" +
	"usageKnown\x18\x01 \x01(\bR\n" +
	"usageKnown\x12\x18\n" +
	"\aentries\x18\x02 \x01(\x04R\aentries\x12\x1a\n" +
	"\bcapacity\x18\x03 \x01(\x04R\bcapacity\x12 \n" +
	"\vsampledPeak\x18\x04 \x01(\x04R\vsampledPeak\x12\x18\n" +
	"\ascanned\x18\x05 \x01(\x04R\ascanned\x12\x18\n" +
	"\aremoved\x18\x06 \x01(\x04R\aremoved\"\x92\x05\n" +
	"\rEBPFUDPStatus\x12\"\n" +
	"\fsessionCount\x18\x01 \x01(\x03R\fsessionCount\x12 \n" +
	"\vcleanupMode\x18\x02 \x01(\tR\vcleanupMode\x122\n" +
	"\x14userspaceCleanupMode\x18\x03 \x01(\tR\x14userspaceCleanupMode\x12 \n" +
	"\vstorageMode\x18\x04 \x01(\tR\vstorageMode\x12\x1a\n" +
	"\btimeMode\x18\x05 \x01(\tR\btimeMode\x12\x14\n" +
	"\x05state\x18\x06 \x01(\tR\x05state\x12\"\n" +
	"\frecoveryMode\x18\a \x01(\tR\frecoveryMode\x12 \n" +
	"\vmapPressure\x18\b \x01(\tR\vmapPressure\x12,\n" +
	"\x11networkGeneration\x18\t \x01(\rR\x11networkGeneration\x12(\n" +
	"\x0freleaseObserver\x18\n" +
	" \x01(\bR\x0freleaseObserver\x124\n" +
	"\x15releaseFallbackReason\x18\v \x01(\tR\x15releaseFallbackReason\x12&\n" +
	"\x0ereleaseProgram\x18\f \x01(\tR\x0ereleaseProgram\x12/\n" +
	"\x03nat\x18\r \x01(\v2\x1d.daemon.EBPFUDPNATDiagnosticsR\x03nat\x12I\n" +
	"\freplySockets\x18\x0e \x01(\v2%.daemon.EBPFUDPReplySocketDiagnosticsR\freplySockets\x12;\n" +
	"\areceive\x18\x0f \x03(\v2!.daemon.EBPFUDPReceiveDiagnosticsR\areceive\"\xf9\x06\n" +
	"\x12EBPFRecoveryStatus\x12\x1c\n" +
	"\tlastError\x18\x01 \x01(\tR\tlastError\x12\"\n" +
	"\fcurrentIssue\x18\x02 \x01(\tR\fcurrentIssue\x12%\n" +
	"\vlastErrorAt\x18\x03 \x01(\x03H\x00R\vlastErrorAt\x88\x01\x01\x12+\n" +
	"\x0elastRecoveryAt\x18\x04 \x01(\x03H\x01R\x0elastRecoveryAt\x88\x01\x01\x12\x18\n" +
	"\apending\x18\x05 \x01(\bR\apending\x12$\n" +
	"\runrecoverable\x18\x06 \x01(\bR\runrecoverable\x12%\n" +
	"\vnextRetryAt\x18\a \x01(\x03H\x02R\vnextRetryAt\x88\x01\x01\x12.\n" +
	"\x12cgroupRingbufDrops\x18\b \x01(\x04R\x12cgroupRingbufDrops\x122\n" +
	"\x14cgroupQueueOverflows\x18\t \x01(\x04R\x14cgroupQueueOverflows\x129\n" +
	"\x15cgroupQueueOverflowAt\x18\n" +
	" \x01(\x03H\x03R\x15cgroupQueueOverflowAt\x88\x01\x01\x128\n" +
	"\x17cgroupDeadlineOverflows\x18\v \x01(\x04R\x17cgroupDeadlineOverflows\x122\n" +
	"\x14cgroupReaderFailures\x18\f \x01(\x04R\x14cgroupReaderFailures\x12\"\n" +
	"\fcgroupSweeps\x18\r \x01(\x04R\fcgroupSweeps\x120\n" +
	"\x13cgroupPartialSweeps\x18\x0e \x01(\x04R\x13cgroupPartialSweeps\x120\n" +
	"\x13cgroupSweepFailures\x18\x0f \x01(\x04R\x13cgroupSweepFailures\x128\n" +
	"\x17cgroupRingbufDropsKnown\x18\x10 \x01(\bR\x17cgroupRingbufDropsKnown\x12J\n" +
	"\rcgroupReclaim\x18\x11 \x01(\v2$.daemon.EBPFCgroupReclaimDiagnosticsR\rcgroupReclaimB\x0e\n" +
	"\f_lastErrorAtB\x11\n" +
	"\x0f_lastRecoveryAtB\x0e\n" +
	"\f_nextRetryAtB\x18\n" +
	"\x16_cgroupQueueOverflowAt\"\x8e\a\n" +
	"\x1cEBPFCgroupReclaimDiagnostics\x12\x14\n" +
	"\x05scans\x18\x01 \x01(\x04R\x05scans\x12&\n" +
	"\x0escannedEntries\x18\x02 \x01(\x04R\x0escannedEntries\x120\n" +
	"\x13candidateDuplicates\x18\x03 \x01(\x04R\x13candidateDuplicates\x12*\n" +
	"\x10reclaimedSockets\x18\x04 \x01(\x04R\x10reclaimedSockets\x12\"\n" +
	"\fskippedScans\x18\x05 \x01(\x04R\fskippedScans\x12&\n" +
	"\x0elastSkipReason\x18\x06 \x01(\tR\x0elastSkipReason\x12\x1a\n" +
	"\bfailures\x18\a \x01(\x04R\bfailures\x12\x1a\n" +
	"\bpressure\x18\b \x01(\bR\bpressure\x120\n" +
	"\x13pressureActivations\x18\t \x01(\x04R\x13pressureActivations\x12(\n" +
	"\x0fnamespaceChecks\x18\n" +
	" \x01(\x04R\x0fnamespaceChecks\x12 \n" +
	"\vsocketDumps\x18\v \x01(\x04R\vsocketDumps\x12 \n" +
	"\vdumpCookies\x18\f \x01(\x04R\vdumpCookies\x12(\n" +
	"\x0fnamespaceTimeNS\x18\r \x01(\x04R\x0fnamespaceTimeNS\x12\x1e\n" +
	"\n" +
	"dumpTimeNS\x18\x0e \x01(\x04R\n" +
	"dumpTimeNS\x12\x18\n" +
	"\abackend\x18\x0f \x01(\tR\abackend\x12&\n" +
	"\x0efallbackReason\x18\x10 \x01(\tR\x0efallbackReason\x120\n" +
	"\x13reconcileIntervalNS\x18\x11 \x01(\x03R\x13reconcileIntervalNS\x12$\n" +
	"\rdestroyEvents\x18\x12 \x01(\x04R\rdestroyEvents\x12*\n" +
	"\x10destroyReclaimed\x18\x13 \x01(\x04R\x10destroyReclaimed\x122\n" +
	"\x14destroyLossIncidents\x18\x14 \x01(\x04R\x14destroyLossIncidents\x124\n" +
	"\x15destroyQueueOverflows\x18\x15 \x01(\x04R\x15destroyQueueOverflows\x124\n" +
	"\x15destroyReaderFailures\x18\x16 \x01(\x04R\x15destroyReaderFailures\"L\n" +
	"\x10EBPFPolicyStatus\x128\n" +
	"\x05epoch\x18\x01 \x01(\v2\".daemon.EBPFPolicyEpochDiagnosticsR\x05epoch\"\x9f\x01\n" +
	"\x11EBPFCounterSample\x12\x16\n" +
	"\x06source\x18\x01 \x01(\tR\x06source\x12\x1c\n" +
	"\tavailable\x18\x02 \x01(\bR\tavailable\x12\x1e\n" +
	"\n" +
	"observedAt\x18\x03 \x01(\x03R\n" +
	"observedAt\x12\x14\n" +
	"\x05error\x18\x04 \x01(\tR\x05error\x12\x1e\n" +
	"\n" +
	"instanceID\x18\x05 \x01(\tR\n" +
	"instanceID\"\x9f\x03\n" +
	"\x19EBPFAttachmentDiagnostics\x12$\n" +
	"\rinterfaceName\x18\x01 \x01(\tR\rinterfaceName\x12&\n" +
	"\x0einterfaceIndex\x18\x02 \x01(\x05R\x0einterfaceIndex\x12\x12\n" +
	"\x04role\x18\x03 \x01(\tR\x04role\x12\x18\n" +
	"\aframing\x18\x04 \x01(\tR\aframing\x12\x1c\n" +
	"\tmechanism\x18\x05 \x01(\tR\tmechanism\x12$\n" +
	"\ricmpEchoReply\x18\x06 \x01(\bR\ricmpEchoReply\x12\x12\n" +
	"\x04slot\x18\a \x01(\x05R\x04slot\x12Q\n" +
	"\n" +
	"selections\x18\b \x03(\v21.daemon.EBPFAttachmentDiagnostics.SelectionsEntryR\n" +
	"selections\x1a[\n" +
	"\x0fSelectionsEntry\x12\x10\n" +
	"\x03key\x18\x01 \x01(\tR\x03key\x122\n" +
	"\x05value\x18\x02 \x01(\v2\x1c.daemon.EBPFBackendSelectionR\x05value:\x028\x01\"O\n" +
	"\x1dEBPFBypassRuleSetBackendState\x12\x18\n" +
	"\aversion\x18\x01 \x01(\x04R\aversion\x12\x14\n" +
	"\x05known\x18\x02 \x01(\bR\x05known\"\x98\x03\n" +
	"\x1cEBPFBypassRuleSetDiagnostics\x12\x1e\n" +
	"\n" +
	"consistent\x18\x01 \x01(\bR\n" +
	"consistent\x12\x18\n" +
	"\apending\x18\x02 \x01(\bR\apending\x12$\n" +
	"\rpolicyVersion\x18\x03 \x01(\x04R\rpolicyVersion\x124\n" +
	"\x15expectedPolicyVersion\x18\x04 \x01(\x04R\x15expectedPolicyVersion\x12\x1e\n" +
	"\n" +
	"retryCount\x18\x05 \x01(\x04R\n" +
	"retryCount\x12Z\n" +
	"\fbackendState\x18\x06 \x03(\v26.daemon.EBPFBypassRuleSetDiagnostics.BackendStateEntryR\fbackendState\x1af\n" +
	"\x11BackendStateEntry\x12\x10\n" +
	"\x03key\x18\x01 \x01(\tR\x03key\x12;\n" +
	"\x05value\x18\x02 \x01(\v2%.daemon.EBPFBypassRuleSetBackendStateR\x05value:\x028\x01\"\x8f\x01\n" +
	"\x1dEBPFUDPReplySocketDiagnostics\x12\x14\n" +
	"\x05count\x18\x01 \x01(\x03R\x05count\x12\x12\n" +
	"\x04peak\x18\x02 \x01(\x03R\x04peak\x12\x18\n" +
	"\aevicted\x18\x03 \x01(\x03R\aevicted\x12*\n" +
	"\x10capacityRejected\x18\x04 \x01(\x03R\x10capacityRejected\"\xb8\f\n" +
	"\fEBPFCounters\x12:\n" +
	"\x18assignmentLookupFailures\x18\x01 \x01(\x04R\x18assignmentLookupFailures\x126\n" +
	"\x16tcSocketLookupFailures\x18\x02 \x01(\x04R\x16tcSocketLookupFailures\x12.\n" +
	"\x12tcSKAssignFailures\x18\x03 \x01(\x04R\x12tcSKAssignFailures\x12>\n" +
	"\x1atcAssignmentUpdateFailures\x18\x04 \x01(\x04R\x1atcAssignmentUpdateFailures\x124\n" +
	"\x15tcLocalFragmentPasses\x18\x05 \x01(\x04R\x15tcLocalFragmentPasses\x126\n" +
	"\x16tcSharedFragmentPasses\x18\x06 \x01(\x04R\x16tcSharedFragmentPasses\x12:\n" +
	"\x18tokenReservationFailures\x18\a \x01(\x04R\x18tokenReservationFailures\x12(\n" +
	"\x0frewriteFailures\x18\b \x01(\x04R\x0frewriteFailures\x12@\n" +
	"\x1bsharedIngressFragmentPasses\x18\v \x01(\x04R\x1bsharedIngressFragmentPasses\x12>\n" +
	"\x1asharedEgressFragmentPasses\x18\f \x01(\x04R\x1asharedEgressFragmentPasses\x128\n" +
	"\x17sharedReconcileFailures\x18\r \x01(\x04R\x17sharedReconcileFailures\x12*\n" +
	"\x10recoveryAttempts\x18\x0e \x01(\x04R\x10recoveryAttempts\x12,\n" +
	"\x11recoverySuccesses\x18\x0f \x01(\x04R\x11recoverySuccesses\x12*\n" +
	"\x10recoveryFailures\x18\x10 \x01(\x04R\x10recoveryFailures\x12,\n" +
	"\x11fakeIPICMPReplies\x18\x11 \x01(\x04R\x11fakeIPICMPReplies\x124\n" +
	"\x15fakeIPICMPPassThrough\x18\x12 \x01(\x04R\x15fakeIPICMPPassThrough\x12D\n" +
	"\x1dfakeIPICMPRewriteFailureDrops\x18\x13 \x01(\x04R\x1dfakeIPICMPRewriteFailureDrops\x126\n" +
	"\x16tcReturnUpdateFailures\x18\x14 \x01(\x04R\x16tcReturnUpdateFailures\x12,\n" +
	"\x11tcReturnConflicts\x18\x15 \x01(\x04R\x11tcReturnConflicts\x126\n" +
	"\x16tcReturnLookupFailures\x18\x16 \x01(\x04R\x16tcReturnLookupFailures\x120\n" +
	"\x13tcReturnFlowMissing\x18\x17 \x01(\x04R\x13tcReturnFlowMissing\x12>\n" +
	"\x1atcReturnGenerationMismatch\x18\x18 \x01(\x04R\x1atcReturnGenerationMismatch\x128\n" +
	"\x17tcReturnFragmentMissing\x18\x19 \x01(\x04R\x17tcReturnFragmentMissing\x128\n" +
	"\x17tcReturnFragmentExpired\x18\x1a \x01(\x04R\x17tcReturnFragmentExpired\x12>\n" +
	"\x1aprocessOwnerUpdateFailures\x18\x1b \x01(\x04R\x1aprocessOwnerUpdateFailures\x12D\n" +
	"\x1dprocessMetadataUpdateFailures\x18\x1c \x01(\x04R\x1dprocessMetadataUpdateFailures\x128\n" +
	"\x17assignmentLookupMissing\x18\x1d \x01(\x04R\x17assignmentLookupMissing\x124\n" +
	"\x15assignmentLookupStale\x18\x1e \x01(\x04R\x15assignmentLookupStaleJ\x04\b\t\x10\n" +
	"J\x04\b\n" +
	"\x10\v\"\xf7\b\n" +
	"\x15EBPFUDPNATDiagnostics\x12&\n" +
	"\x0eactiveSessions\x18\x01 \x01(\x03R\x0eactiveSessions\x12(\n" +
	"\x0fcreatedSessions\x18\x02 \x01(\x04R\x0fcreatedSessions\x12,\n" +
	"\x11capacityEvictions\x18\x03 \x01(\x04R\x11capacityEvictions\x12\x1e\n" +
	"\n" +
	"queueDrops\x18\x04 \x01(\x04R\n" +
	"queueDrops\x120\n" +
	"\x13socketReleaseEvents\x18\x05 \x01(\x04R\x13socketReleaseEvents\x122\n" +
	"\x14socketReleaseMatched\x18\x06 \x01(\x04R\x14socketReleaseMatched\x12F\n" +
	"\x1ependingReleaseCapacityRejected\x18\a \x01(\x04R\x1ependingReleaseCapacityRejected\x12<\n" +
	"\x19redirectAdmissionFailures\x18\t \x01(\x04R\x19redirectAdmissionFailures\x12<\n" +
	"\x19udpTokenAdmissionFailures\x18\n" +
	" \x01(\x04R\x19udpTokenAdmissionFailures\x128\n" +
	"\x17udpTokenReverseFailures\x18\v \x01(\x04R\x17udpTokenReverseFailures\x12:\n" +
	"\x18udpPeerAdmissionFailures\x18\f \x01(\x04R\x18udpPeerAdmissionFailures\x12:\n" +
	"\x18tcpPeerAdmissionFailures\x18\r \x01(\x04R\x18tcpPeerAdmissionFailures\x12B\n" +
	"\x1cudpRecoveryAdmissionFailures\x18\x0e \x01(\x04R\x1cudpRecoveryAdmissionFailures\x12$\n" +
	"\rsendBusyDrops\x18\x0f \x01(\x04R\rsendBusyDrops\x12,\n" +
	"\x11sendTooLargeDrops\x18\x10 \x01(\x04R\x11sendTooLargeDrops\x12\x1e\n" +
	"\n" +
	"queueDepth\x18\x11 \x01(\x03R\n" +
	"queueDepth\x12$\n" +
	"\rqueueCapacity\x18\x12 \x01(\x03R\rqueueCapacity\x12\x1e\n" +
	"\n" +
	"writeCalls\x18\x13 \x01(\x04R\n" +
	"writeCalls\x12\"\n" +
	"\fwriteBatches\x18\x14 \x01(\x04R\fwriteBatches\x12\"\n" +
	"\fwritePackets\x18\x15 \x01(\x04R\fwritePackets\x12\x1e\n" +
	"\n" +
	"queueBytes\x18\x16 \x01(\x03R\n" +
	"queueBytes\x12,\n" +
	"\x11queueByteCapacity\x18\x17 \x01(\x03R\x11queueByteCapacity\x12.\n" +
	"\x12replyRejectedDrops\x18\x18 \x01(\x04R\x12replyRejectedDropsJ\x04\b\b\x10\tR\x18releaseNotificationDrops\"\xda\x01\n" +
	"\x1aEBPFPolicyEpochDiagnostics\x12&\n" +
	"\x0elocalConfirmed\x18\x01 \x01(\x04R\x0elocalConfirmed\x12$\n" +
	"\rlocalExpected\x18\x02 \x01(\x04R\rlocalExpected\x12(\n" +
	"\x0fsharedConfirmed\x18\x03 \x01(\x04R\x0fsharedConfirmed\x12&\n" +
	"\x0esharedExpected\x18\x04 \x01(\x04R\x0esharedExpected\x12\x1c\n" +
	"\tconverged\x18\x05 \x01(\bR\tconverged\"\xe9\x03\n" +
	"\x19EBPFUDPReceiveDiagnostics\x12\x1a\n" +
	"\blistener\x18\x01 \x01(\tR\blistener\x12\x1e\n" +
	"\n" +
	"groEnabled\x18\x02 \x01(\bR\n" +
	"groEnabled\x12\x1e\n" +
	"\n" +
	"readBuffer\x18\x03 \x01(\x03R\n" +
	"readBuffer\x12 \n" +
	"\vkernelDrops\x18\x04 \x01(\x04R\vkernelDrops\x12 \n" +
	"\vreadBatches\x18\x05 \x01(\x04R\vreadBatches\x12 \n" +
	"\vfullBatches\x18\x06 \x01(\x04R\vfullBatches\x12*\n" +
	"\x10receivedMessages\x18\a \x01(\x04R\x10receivedMessages\x12\x1c\n" +
	"\tdatagrams\x18\b \x01(\x04R\tdatagrams\x12\x1e\n" +
	"\n" +
	"groPackets\x18\t \x01(\x04R\n" +
	"groPackets\x12 \n" +
	"\vgroSegments\x18\n" +
	" \x01(\x04R\vgroSegments\x12\x1c\n" +
	"\ttruncated\x18\v \x01(\x04R\ttruncated\x12\x1c\n" +
	"\tbatchSize\x18\f \x01(\x03R\tbatchSize\x12\x1a\n" +
	"\bmaxBatch\x18\r \x01(\x04R\bmaxBatch\x12&\n" +
	"\x0epartialBatches\x18\x0e \x01(\x04R\x0epartialBatchesB%Z#github.com/sagernet/sing-box/daemonb\x06proto3"

var (
	file_daemon_ebpf_diagnostics_proto_rawDescOnce sync.Once
	file_daemon_ebpf_diagnostics_proto_rawDescData []byte
)

func file_daemon_ebpf_diagnostics_proto_rawDescGZIP() []byte {
	file_daemon_ebpf_diagnostics_proto_rawDescOnce.Do(func() {
		file_daemon_ebpf_diagnostics_proto_rawDescData = protoimpl.X.CompressGZIP(unsafe.Slice(unsafe.StringData(file_daemon_ebpf_diagnostics_proto_rawDesc), len(file_daemon_ebpf_diagnostics_proto_rawDesc)))
	})
	return file_daemon_ebpf_diagnostics_proto_rawDescData
}

var (
	file_daemon_ebpf_diagnostics_proto_msgTypes = make([]protoimpl.MessageInfo, 32)
	file_daemon_ebpf_diagnostics_proto_goTypes  = []any{
		(*EBPFDiagnosticsRequest)(nil),        // 0: daemon.EBPFDiagnosticsRequest
		(*EBPFDiagnosticsResponse)(nil),       // 1: daemon.EBPFDiagnosticsResponse
		(*EBPFKernelRuntimeDiagnostics)(nil),  // 2: daemon.EBPFKernelRuntimeDiagnostics
		(*EBPFProgramDiagnostics)(nil),        // 3: daemon.EBPFProgramDiagnostics
		(*EBPFMapOccupancyDiagnostics)(nil),   // 4: daemon.EBPFMapOccupancyDiagnostics
		(*EBPFMapDiagnostics)(nil),            // 5: daemon.EBPFMapDiagnostics
		(*EBPFMapSemantics)(nil),              // 6: daemon.EBPFMapSemantics
		(*EBPFBackendSelection)(nil),          // 7: daemon.EBPFBackendSelection
		(*EBPFMapEntryCount)(nil),             // 8: daemon.EBPFMapEntryCount
		(*EBPFSelfBypassFallbackAttempt)(nil), // 9: daemon.EBPFSelfBypassFallbackAttempt
		(*EBPFInboundDiagnostics)(nil),        // 10: daemon.EBPFInboundDiagnostics
		(*EBPFPathDiagnostics)(nil),           // 11: daemon.EBPFPathDiagnostics
		(*EBPFSelfBypassDiagnostics)(nil),     // 12: daemon.EBPFSelfBypassDiagnostics
		(*EBPFTCStatus)(nil),                  // 13: daemon.EBPFTCStatus
		(*EBPFTCAssignmentStatus)(nil),        // 14: daemon.EBPFTCAssignmentStatus
		(*EBPFTCReturnStatus)(nil),            // 15: daemon.EBPFTCReturnStatus
		(*EBPFUDPStatus)(nil),                 // 16: daemon.EBPFUDPStatus
		(*EBPFRecoveryStatus)(nil),            // 17: daemon.EBPFRecoveryStatus
		(*EBPFCgroupReclaimDiagnostics)(nil),  // 18: daemon.EBPFCgroupReclaimDiagnostics
		(*EBPFPolicyStatus)(nil),              // 19: daemon.EBPFPolicyStatus
		(*EBPFCounterSample)(nil),             // 20: daemon.EBPFCounterSample
		(*EBPFAttachmentDiagnostics)(nil),     // 21: daemon.EBPFAttachmentDiagnostics
		(*EBPFBypassRuleSetBackendState)(nil), // 22: daemon.EBPFBypassRuleSetBackendState
		(*EBPFBypassRuleSetDiagnostics)(nil),  // 23: daemon.EBPFBypassRuleSetDiagnostics
		(*EBPFUDPReplySocketDiagnostics)(nil), // 24: daemon.EBPFUDPReplySocketDiagnostics
		(*EBPFCounters)(nil),                  // 25: daemon.EBPFCounters
		(*EBPFUDPNATDiagnostics)(nil),         // 26: daemon.EBPFUDPNATDiagnostics
		(*EBPFPolicyEpochDiagnostics)(nil),    // 27: daemon.EBPFPolicyEpochDiagnostics
		(*EBPFUDPReceiveDiagnostics)(nil),     // 28: daemon.EBPFUDPReceiveDiagnostics
		nil,                                   // 29: daemon.EBPFInboundDiagnostics.SelectionsEntry
		nil,                                   // 30: daemon.EBPFAttachmentDiagnostics.SelectionsEntry
		nil,                                   // 31: daemon.EBPFBypassRuleSetDiagnostics.BackendStateEntry
	}
)
var file_daemon_ebpf_diagnostics_proto_depIdxs = []int32{
	10, // 0: daemon.EBPFDiagnosticsResponse.inbounds:type_name -> daemon.EBPFInboundDiagnostics
	2,  // 1: daemon.EBPFDiagnosticsResponse.kernelRuntime:type_name -> daemon.EBPFKernelRuntimeDiagnostics
	3,  // 2: daemon.EBPFKernelRuntimeDiagnostics.programs:type_name -> daemon.EBPFProgramDiagnostics
	4,  // 3: daemon.EBPFKernelRuntimeDiagnostics.mapOccupancy:type_name -> daemon.EBPFMapOccupancyDiagnostics
	5,  // 4: daemon.EBPFMapOccupancyDiagnostics.maps:type_name -> daemon.EBPFMapDiagnostics
	8,  // 5: daemon.EBPFMapDiagnostics.entryBreakdown:type_name -> daemon.EBPFMapEntryCount
	6,  // 6: daemon.EBPFMapDiagnostics.metadata:type_name -> daemon.EBPFMapSemantics
	9,  // 7: daemon.EBPFBackendSelection.fallbackAttempts:type_name -> daemon.EBPFSelfBypassFallbackAttempt
	11, // 8: daemon.EBPFInboundDiagnostics.local:type_name -> daemon.EBPFPathDiagnostics
	11, // 9: daemon.EBPFInboundDiagnostics.shared:type_name -> daemon.EBPFPathDiagnostics
	12, // 10: daemon.EBPFInboundDiagnostics.selfBypass:type_name -> daemon.EBPFSelfBypassDiagnostics
	13, // 11: daemon.EBPFInboundDiagnostics.tc:type_name -> daemon.EBPFTCStatus
	16, // 12: daemon.EBPFInboundDiagnostics.udp:type_name -> daemon.EBPFUDPStatus
	17, // 13: daemon.EBPFInboundDiagnostics.recovery:type_name -> daemon.EBPFRecoveryStatus
	19, // 14: daemon.EBPFInboundDiagnostics.policy:type_name -> daemon.EBPFPolicyStatus
	29, // 15: daemon.EBPFInboundDiagnostics.selections:type_name -> daemon.EBPFInboundDiagnostics.SelectionsEntry
	21, // 16: daemon.EBPFInboundDiagnostics.attachments:type_name -> daemon.EBPFAttachmentDiagnostics
	25, // 17: daemon.EBPFInboundDiagnostics.counters:type_name -> daemon.EBPFCounters
	20, // 18: daemon.EBPFInboundDiagnostics.counterSamples:type_name -> daemon.EBPFCounterSample
	2,  // 19: daemon.EBPFInboundDiagnostics.kernelRuntime:type_name -> daemon.EBPFKernelRuntimeDiagnostics
	23, // 20: daemon.EBPFPathDiagnostics.bypassRuleSet:type_name -> daemon.EBPFBypassRuleSetDiagnostics
	9,  // 21: daemon.EBPFSelfBypassDiagnostics.fallbackAttempts:type_name -> daemon.EBPFSelfBypassFallbackAttempt
	14, // 22: daemon.EBPFTCStatus.assignment:type_name -> daemon.EBPFTCAssignmentStatus
	15, // 23: daemon.EBPFTCStatus.returns:type_name -> daemon.EBPFTCReturnStatus
	26, // 24: daemon.EBPFUDPStatus.nat:type_name -> daemon.EBPFUDPNATDiagnostics
	24, // 25: daemon.EBPFUDPStatus.replySockets:type_name -> daemon.EBPFUDPReplySocketDiagnostics
	28, // 26: daemon.EBPFUDPStatus.receive:type_name -> daemon.EBPFUDPReceiveDiagnostics
	18, // 27: daemon.EBPFRecoveryStatus.cgroupReclaim:type_name -> daemon.EBPFCgroupReclaimDiagnostics
	27, // 28: daemon.EBPFPolicyStatus.epoch:type_name -> daemon.EBPFPolicyEpochDiagnostics
	30, // 29: daemon.EBPFAttachmentDiagnostics.selections:type_name -> daemon.EBPFAttachmentDiagnostics.SelectionsEntry
	31, // 30: daemon.EBPFBypassRuleSetDiagnostics.backendState:type_name -> daemon.EBPFBypassRuleSetDiagnostics.BackendStateEntry
	7,  // 31: daemon.EBPFInboundDiagnostics.SelectionsEntry.value:type_name -> daemon.EBPFBackendSelection
	7,  // 32: daemon.EBPFAttachmentDiagnostics.SelectionsEntry.value:type_name -> daemon.EBPFBackendSelection
	22, // 33: daemon.EBPFBypassRuleSetDiagnostics.BackendStateEntry.value:type_name -> daemon.EBPFBypassRuleSetBackendState
	34, // [34:34] is the sub-list for method output_type
	34, // [34:34] is the sub-list for method input_type
	34, // [34:34] is the sub-list for extension type_name
	34, // [34:34] is the sub-list for extension extendee
	0,  // [0:34] is the sub-list for field type_name
}

func init() { file_daemon_ebpf_diagnostics_proto_init() }
func file_daemon_ebpf_diagnostics_proto_init() {
	if File_daemon_ebpf_diagnostics_proto != nil {
		return
	}
	file_daemon_ebpf_diagnostics_proto_msgTypes[12].OneofWrappers = []any{}
	file_daemon_ebpf_diagnostics_proto_msgTypes[13].OneofWrappers = []any{}
	file_daemon_ebpf_diagnostics_proto_msgTypes[14].OneofWrappers = []any{}
	file_daemon_ebpf_diagnostics_proto_msgTypes[17].OneofWrappers = []any{}
	type x struct{}
	out := protoimpl.TypeBuilder{
		File: protoimpl.DescBuilder{
			GoPackagePath: reflect.TypeOf(x{}).PkgPath(),
			RawDescriptor: unsafe.Slice(unsafe.StringData(file_daemon_ebpf_diagnostics_proto_rawDesc), len(file_daemon_ebpf_diagnostics_proto_rawDesc)),
			NumEnums:      0,
			NumMessages:   32,
			NumExtensions: 0,
			NumServices:   0,
		},
		GoTypes:           file_daemon_ebpf_diagnostics_proto_goTypes,
		DependencyIndexes: file_daemon_ebpf_diagnostics_proto_depIdxs,
		MessageInfos:      file_daemon_ebpf_diagnostics_proto_msgTypes,
	}.Build()
	File_daemon_ebpf_diagnostics_proto = out.File
	file_daemon_ebpf_diagnostics_proto_goTypes = nil
	file_daemon_ebpf_diagnostics_proto_depIdxs = nil
}
