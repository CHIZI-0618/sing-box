//go:build with_ebpf && (linux || android)

package ebpf

import "github.com/sagernet/sing/common/ranges"

// uidRange and portRange are sing-box configuration-side ranges. They are
// deliberately kept out of sing-ebpf: the library receives only final
// UIDDecision and PortDecision actions, while parsing and selector semantics
// belong to this inbound.
type uidRange = ranges.Range[uint32]
type portRange = ranges.Range[uint16]

type localUIDPolicy struct {
	BypassPrivateAddress bool
	IncludeUIDConfigured bool
	IncludeUID           []uidRange
	ExcludeUID           []uidRange
}
