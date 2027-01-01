//go:build with_ebpf && (linux || android)

package route

import "github.com/sagernet/sing-box/common/process"

// FindProcessLevel lets the eBPF inbound reuse the router's current rule-set
// requirements without expanding the adapter.Router contract.
func (r *Router) FindProcessLevel() process.FindLevel {
	return r.findProcessLevel()
}
